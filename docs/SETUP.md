# Setup

## Prerequisites

- Python 3.11 or newer.
- Network access to the CVE API (default `https://cveawg.mitre.org/api`, see
  [CONFIGURATION.md](CONFIGURATION.md#cve-search-api-verification)) unless the record is already cached.
- For some targets, external tools on the machine running CVE_Sentinel:

| Target | Tool needed | Why |
| --- | --- | --- |
| `image:<ref>` (not a tarball) | `docker` CLI and a reachable daemon | the image is exported with `docker save`; no container is started |
| `acr`, `gcp-ar` | `skopeo` | images are pulled into an OCI layout; registry login comes from your ambient container credential store (for example `az acr login`, `gcloud auth configure-docker`) |
| `local`, `linux` hosts | `dpkg-query` and/or `rpm`, optionally `python3 -m pip` | package inventory (missing tools are skipped by the inventory step) |

Image tarballs (`image:./app.tar`), OCI layout directories, `path:` and SBOM scans need none of these.

## Install with a virtualenv

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .                       # core
pip install -e ".[aws]"                # boto3 (aws-ec2, ecr, lambda)
pip install -e ".[azure]"              # azure-vm, acr
pip install -e ".[gcp]"                # gcp-gce, gcp-ar
pip install -e ".[k8s]"                # k8s
pip install -e ".[ssh]"                # linux (SSH)
pip install -e ".[winrm]"              # windows (WinRM)
pip install -e ".[dev]"                # pytest + hypothesis for development
```

Dependencies are pinned in `pyproject.toml`. Check the install:

```bash
cve-sentinel --version
cve-sentinel --help
```

## Install with Poetry

`pyproject.toml` uses a PEP 621 `[project]` table with a hatchling build backend. With a Poetry
version that supports PEP 621 projects (Poetry 2.x), run:

```bash
poetry install
poetry install --extras "aws azure gcp k8s ssh winrm"
poetry run cve-sentinel --help
```

If your Poetry cannot read PEP 621 metadata, use the virtualenv method above.

## Credentials: the rules

- CVE_Sentinel reads credentials only from the environment, the provider's default credential
  chain, the SSH agent, or a key file named in the environment. Never from `config.yaml` or from
  `--target` values. A config key or target parameter whose name looks like a secret
  (`password`, `token`, `secret`, `key`, `credential`, ...) is rejected with exit code 2.
- Proxy URLs must not embed credentials.
- Values of credential-looking environment variables are redacted from logs, error text and reports.

Environment variables CVE_Sentinel itself reads for credentials:

| Variable | Used by |
| --- | --- |
| `CVE_SENTINEL_API_TOKEN` | optional bearer token for the CVE API |
| `CVE_SENTINEL_SSH_KEY_FILE` | optional private key file for `linux` targets |
| `CVE_SENTINEL_SSH_KEY_PASSPHRASE` | optional passphrase for that key |
| `CVE_SENTINEL_WINRM_USER`, `CVE_SENTINEL_WINRM_PASSWORD` | required for `windows` targets |

All other cloud credentials come from the provider SDK chains described below.

## SSH (Linux hosts)

Target: `linux:[user@]host[:port]`.

- Authentication: the running SSH agent, or the key in `CVE_SENTINEL_SSH_KEY_FILE` (with
  `CVE_SENTINEL_SSH_KEY_PASSPHRASE` if encrypted). Without a key file, the default keys in `~/.ssh`
  are also tried.
- Host keys are verified. Unknown or mismatched host keys are **rejected** (no auto-add), and the
  target is reported as failed with a host-key verification error. System known_hosts is loaded; to
  add a dedicated file, set `scan.ssh_known_hosts` (or `CVE_SENTINEL_SCAN__SSH_KNOWN_HOSTS`).

```bash
ssh-keyscan -p 22 host.example >> ~/.ssh/known_hosts      # verify the fingerprint out of band first
export CVE_SENTINEL_SSH_KEY_FILE=~/.ssh/id_ed25519
cve-sentinel scan --cve-id CVE-2026-111497 -t linux:scanner@host.example:22
```

- Only fixed, read-only inventory commands are run (package database queries and a library search).
  The remote account needs no write access and no elevated privileges beyond reading package
  metadata and the searched library directories (`/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`,
  `/usr/local/lib`, `/opt`).
- Connection timeout: `scan.connect_timeout_s`.

## WinRM (Windows hosts)

Target: `windows:host[:port][,scheme=http|https][,auth=ntlm]`. Defaults: `https` on port 5986,
`http` on 5985, auth `ntlm`. Set `CVE_SENTINEL_WINRM_USER` and `CVE_SENTINEL_WINRM_PASSWORD` in the
environment. The scan runs one read-only PowerShell query of the registry uninstall keys. Prefer
`https`.

## AWS

Install `.[aws]`. Credentials: the standard AWS chain (environment variables, shared config/profile,
instance or task role). Select regions with `cloud.aws_regions`, `--aws-region` (repeatable) or
`region=` in the target.

| Target | Calls made |
| --- | --- |
| `aws-ec2:<instance-id>` | `ssm:DescribeInstanceInformation`, `ssm:SendCommand` (documents `AWS-RunShellScript` / `AWS-RunPowerShellScript`), `ssm:GetCommandInvocation` |
| `ecr:<repository>` | `ecr:DescribeImages`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` |
| `lambda` | `lambda:ListFunctions`, `lambda:GetFunction` |

Example policy sketch (replace placeholders; narrow `Resource` as far as you can):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelSsmInventory",
      "Effect": "Allow",
      "Action": ["ssm:DescribeInstanceInformation"],
      "Resource": "*"
    },
    {
      "Sid": "SentinelSsmRun",
      "Effect": "Allow",
      "Action": ["ssm:SendCommand"],
      "Resource": [
        "arn:aws:ssm:REGION::document/AWS-RunShellScript",
        "arn:aws:ssm:REGION::document/AWS-RunPowerShellScript",
        "arn:aws:ec2:REGION:ACCOUNT_ID:instance/INSTANCE_ID"
      ]
    },
    {
      "Sid": "SentinelSsmResult",
      "Effect": "Allow",
      "Action": ["ssm:GetCommandInvocation"],
      "Resource": "*"
    },
    {
      "Sid": "SentinelEcrRead",
      "Effect": "Allow",
      "Action": ["ecr:DescribeImages", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
      "Resource": "arn:aws:ecr:REGION:ACCOUNT_ID:repository/REPOSITORY"
    },
    {
      "Sid": "SentinelLambdaRead",
      "Effect": "Allow",
      "Action": ["lambda:ListFunctions", "lambda:GetFunction"],
      "Resource": "*"
    }
  ]
}
```

Notes:

- `ssm:SendCommand` is the one non-read API. The script that CVE_Sentinel sends is fixed and
  read-only, but IAM cannot express that: a principal allowed to send these documents to an instance
  can run arbitrary commands on it. Scope it to specific instances, or prefer scanning an SBOM or
  image instead.
- EC2 targets must be managed by Systems Manager and online. Others are reported as skipped with
  the reason.
- If a call is denied, the report names the denied action and the target. Add only that action.
- `ecr:GetAuthorizationToken` is not used; layers are fetched with the presigned URLs that
  `ecr:GetDownloadUrlForLayer` returns.

## Azure

Install `.[azure]`. Credentials: `DefaultAzureCredential` (environment variables, managed identity,
`az login`, and so on). Subscription: `subscription=` in the target or `cloud.azure_subscriptions`.

| Target | Operations reported in denial messages |
| --- | --- |
| `azure-vm` | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/runCommand/action` |
| `acr:<registry>` | `Microsoft.ContainerRegistry/registries/manifests/read`; pulling layers (via `skopeo`) also needs registry pull rights, for example the built-in `AcrPull` role |

Use a custom role limited to those actions at the narrowest scope (resource group or single
resource). As with SSM, `runCommand/action` lets the principal run commands on the VM; CVE_Sentinel
only sends fixed read-only inventory queries.

## GCP

Install `.[gcp]`. Credentials: Application Default Credentials (`gcloud auth application-default
login`, a service account on the host, or `GOOGLE_APPLICATION_CREDENTIALS`). Project: `project=` in
the target or `cloud.gcp_projects`.

| Target | Operations |
| --- | --- |
| `gcp-gce:<instance>,project=P,zone=Z` | OS Config inventory read: `osconfig.inventories.get` (single instance) and list. No SSH is opened. The instance needs the OS Config agent reporting inventory |
| `gcp-ar:<repository>,project=P,location=L` | list repositories and Docker images in Artifact Registry; pulling layers (via `skopeo`) needs read access to the repository, for example `roles/artifactregistry.reader` |

For Compute Engine use a custom role with the OS Config inventory read permissions
(`roles/osconfig.inventoryViewer` covers them) at project scope.

## Kubernetes

Install `.[k8s]`. Credentials: your kubeconfig (optionally the named `context`) or the in-cluster
service account. Only pod `list` calls are made. RBAC sketch:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cve-sentinel-reader
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list"]
```

Use a `Role` and `RoleBinding` per namespace if you pass `namespaces=`. Each unique image digest is
handed once to the image scanner and the result is fanned out to every pod and container using it.

The `k8s` scanner passes images to the image scanner as registry references. With no registry
fetcher injected, the image scanner defaults to `skopeo` (it must be on `PATH`), pulling each image
into a temporary OCI layout. If `skopeo` is missing or the pull fails, that image scan fails and the
`k8s` target is reported as failed (exit code 3). Pod listing and the permissions above are
unaffected.

## Verifying the setup offline

```bash
cve-sentinel scan --cve-id CVE-2026-111497 -t local -t k8s:my-context --dry-run
```

`--dry-run` prints each target with the scanner that would handle it and makes no connection.
