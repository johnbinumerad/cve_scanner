"""Rule validators (Requirements 14.6, 14.7).

Pure-Python, network-free structural validators for every generated rule format.
Optional tooling (``yara-python``, ``suricata -T``) is used only when present.
Validators never raise: every problem is returned as a :class:`ValidationIssue`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from cve_sentinel.errors import RuntimeSentinelError


@dataclass(frozen=True)
class ValidationIssue:
    line: int  # 1-based; 0 when not attributable to a line
    reason: str

    def __str__(self) -> str:
        return f"line {self.line}: {self.reason}" if self.line else self.reason


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    errors: list[ValidationIssue] = field(default_factory=list)

    def summary(self) -> str:
        return "; ".join(str(e) for e in self.errors)


class RuleValidationError(RuntimeSentinelError):
    """A generated rule failed validation (exit code 3, Req 14.7)."""

    def __init__(self, rule_id: str, error: str) -> None:
        self.rule_id = rule_id
        self.error = error
        super().__init__(f"rule {rule_id} failed validation: {error}")


def _result(errors: list[ValidationIssue]) -> ValidationResult:
    return ValidationResult(not errors, errors)


# -- Suricata ---------------------------------------------------------------

_SURICATA_ACTIONS = {"alert", "drop", "reject", "pass", "rejectsrc", "rejectdst", "rejectboth"}
_SURICATA_HEAD = re.compile(
    r"^(?P<action>\w+)\s+(?P<proto>[\w-]+)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s+"
    r"(?P<dir>->|<>)\s+(?P<dst>\S+)\s+(?P<dport>\S+)\s*\((?P<opts>.*)\)\s*$",
    re.DOTALL,
)


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines; drop blanks/comments. Returns (start_line, text)."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start = 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            start = n
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        out.append((start, " ".join(s.strip() for s in buf)))
        buf = []
    if buf:
        out.append((start, " ".join(s.strip() for s in buf)))
    return out


def _split_options(opts: str) -> tuple[list[str], bool]:
    """Split on unescaped ';' outside quotes. Returns (options, quotes_balanced)."""
    parts: list[str] = []
    cur: list[str] = []
    in_q = False
    i = 0
    while i < len(opts):
        ch = opts[i]
        if ch == "\\" and i + 1 < len(opts):
            cur.append(opts[i:i + 2])
            i += 2
            continue
        if ch == '"':
            in_q = not in_q
        if ch == ";" and not in_q:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return [p for p in parts if p], not in_q


def validate_suricata(body: str) -> ValidationResult:
    errors: list[ValidationIssue] = []
    lines = _logical_lines(body)
    if not lines:
        return _result([ValidationIssue(0, "no rule found")])
    for n, line in lines:
        m = _SURICATA_HEAD.match(line)
        if not m:
            errors.append(ValidationIssue(
                n, "malformed rule: expected 'action proto src sport -> dst dport (options)'"))
            continue
        if m["action"] not in _SURICATA_ACTIONS:
            errors.append(ValidationIssue(n, f"unknown action '{m['action']}'"))
        opts, balanced = _split_options(m["opts"])
        if not balanced:
            errors.append(ValidationIssue(n, "unbalanced double quote in options"))
        if not m["opts"].rstrip().endswith(";"):
            errors.append(ValidationIssue(n, "options must end with ';'"))
        keys = {o.split(":", 1)[0].strip() for o in opts}
        sids = [o for o in opts if o.split(":", 1)[0].strip() == "sid"]
        if not sids:
            errors.append(ValidationIssue(n, "missing required 'sid' option"))
        else:
            val = sids[0].partition(":")[2].strip()
            if not val.isdigit():
                errors.append(ValidationIssue(n, f"sid must be numeric, got '{val}'"))
        if "msg" not in keys:
            errors.append(ValidationIssue(n, "missing required 'msg' option"))
        for brk_open, brk_close in (("[", "]"),):
            for field_name in ("src", "sport", "dst", "dport"):
                v = m[field_name]
                if v.count(brk_open) != v.count(brk_close):
                    errors.append(ValidationIssue(n, f"unbalanced brackets in {field_name} '{v}'"))
    return _result(errors)


def _suricata_binary_check(body: str) -> list[ValidationIssue]:
    import shutil  # lazy: optional external tool only
    import subprocess
    import tempfile

    exe = shutil.which("suricata")
    if not exe:
        return []
    try:
        with tempfile.TemporaryDirectory() as td:
            rules = Path(td) / "r.rules"
            rules.write_text(body + "\n", encoding="utf-8")
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [exe, "-T", "-S", str(rules)], capture_output=True, text=True, timeout=60,
                check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        # Config-level failures unrelated to the rule are not rule errors; only flag rule errors.
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        rule_msgs = [m for m in msg if "rule" in m.lower() and "error" in m.lower()]
        return [ValidationIssue(0, f"suricata -T: {m.strip()}") for m in rule_msgs[:3]]
    return []


# -- WAF (ModSecurity-style) ------------------------------------------------

_WAF_DIRECTIVES = {
    "SecRule", "SecAction", "SecRuleRemoveById", "SecRuleUpdateActionById",
    "SecRuleUpdateTargetById", "SecMarker", "SecDefaultAction", "SecRuleEngine",
    "SecRequestBodyAccess", "SecResponseBodyAccess", "SecComponentSignature",
    "SecRuleRemoveByTag", "SecRuleRemoveByMsg",
}


def _quotes_balanced(s: str) -> bool:
    in_q = False
    i = 0
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == '"':
            in_q = not in_q
        i += 1
    return not in_q


def validate_waf(body: str) -> ValidationResult:
    errors: list[ValidationIssue] = []
    lines = _logical_lines(body)
    if not lines:
        return _result([ValidationIssue(0, "no directive found")])
    for n, line in lines:
        word = line.split(None, 1)[0]
        if word not in _WAF_DIRECTIVES:
            errors.append(ValidationIssue(n, f"unknown directive '{word}'"))
            continue
        if not _quotes_balanced(line):
            errors.append(ValidationIssue(n, "unbalanced double quote"))
            continue
        if word == "SecRule":
            rest = line[len(word):].strip()
            if not rest or rest.startswith('"'):
                errors.append(ValidationIssue(n, "SecRule is missing its variables argument"))
            elif not re.search(r'"(?:[^"\\]|\\.)*"', rest):
                errors.append(ValidationIssue(n, "SecRule requires a quoted operator argument"))
        elif word == "SecAction" and not re.search(r'"[^"]*"\s*$', line):
            errors.append(ValidationIssue(n, "SecAction requires a quoted actions argument"))
    return _result(errors)


# -- Sigma ------------------------------------------------------------------

def validate_sigma(body: str) -> ValidationResult:
    try:
        import yaml
    except ImportError:  # pragma: no cover - PyYAML is a core dependency
        return _result([ValidationIssue(0, "PyYAML unavailable")])
    try:
        doc = yaml.safe_load(body)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        reason = getattr(exc, "problem", None) or str(exc)
        return _result([ValidationIssue(mark.line + 1 if mark else 0, f"invalid YAML: {reason}")])
    if not isinstance(doc, dict):
        return _result([ValidationIssue(1, "Sigma rule must be a YAML mapping")])
    errors: list[ValidationIssue] = []

    def line_of(key: str) -> int:
        for n, ln in enumerate(body.splitlines(), 1):
            if re.match(rf"^{re.escape(key)}\s*:", ln):
                return n
        return 0

    for key in ("title", "logsource", "detection"):
        if key not in doc:
            errors.append(ValidationIssue(0, f"missing required field '{key}'"))
    if "title" in doc and not (isinstance(doc["title"], str) and doc["title"].strip()):
        errors.append(ValidationIssue(line_of("title"), "title must be a non-empty string"))
    ls = doc.get("logsource")
    if "logsource" in doc:
        if not isinstance(ls, dict) or not ls:
            errors.append(ValidationIssue(line_of("logsource"),
                                          "logsource must be a non-empty mapping"))
        elif not any(k in ls for k in ("category", "product", "service")):
            errors.append(ValidationIssue(
                line_of("logsource"), "logsource needs one of category, product, service"))
    det = doc.get("detection")
    if "detection" in doc:
        ln = line_of("detection")
        if not isinstance(det, dict):
            errors.append(ValidationIssue(ln, "detection must be a mapping"))
        else:
            if "condition" not in det:
                errors.append(ValidationIssue(ln, "detection is missing 'condition'"))
            elif not isinstance(det["condition"], (str, list)) or not det["condition"]:
                errors.append(ValidationIssue(ln, "detection.condition must be a non-empty "
                                                  "string or list"))
            elif isinstance(det["condition"], str):
                names = {k for k in det if k != "condition"}
                if not names:
                    errors.append(ValidationIssue(ln, "detection defines no selections"))
                else:
                    ids = set(re.findall(r"[A-Za-z_][A-Za-z0-9_*]*", det["condition"]))
                    kw = {"and", "or", "not", "of", "them", "all", "1", "count", "by", "near"}
                    for ident in sorted(ids - kw):
                        if "*" in ident:
                            pat = re.compile("^" + re.escape(ident).replace(r"\*", ".*") + "$")
                            if not any(pat.match(k) for k in names):
                                errors.append(ValidationIssue(
                                    ln, f"condition pattern '{ident}' matches no selection"))
                        elif ident not in names:
                            errors.append(ValidationIssue(
                                ln, f"condition references undefined selection '{ident}'"))
    if "level" in doc and doc["level"] not in {
            "informational", "low", "medium", "high", "critical"}:
        errors.append(ValidationIssue(line_of("level"), f"invalid level '{doc['level']}'"))
    return _result(errors)


# -- Osquery ----------------------------------------------------------------

def _strip_sql(body: str) -> tuple[str, bool]:
    """Remove -- and /* */ comments outside string literals. Returns (sql, strings_ok)."""
    out: list[str] = []
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch == "'":
            j = i + 1
            while j < n:
                if body[j] == "'":
                    if j + 1 < n and body[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            else:
                return "".join(out), False
            out.append(body[i:j + 1])
            i = j + 1
        elif body.startswith("--", i):
            while i < n and body[i] != "\n":
                i += 1
        elif body.startswith("/*", i):
            end = body.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out), True


def validate_osquery(body: str) -> ValidationResult:
    sql, ok = _strip_sql(body)
    if not ok:
        return _result([ValidationIssue(0, "unterminated string literal")])
    flat = sql.strip()
    if not flat:
        return _result([ValidationIssue(0, "no SQL statement found")])
    errors: list[ValidationIssue] = []

    def lineno(pos_text: str) -> int:
        idx = body.find(pos_text)
        return body.count("\n", 0, idx) + 1 if idx >= 0 else 0

    unq = re.sub(r"'(?:[^']|'')*'", "''", flat)
    first = re.match(r"\s*(\w+)", unq)
    if not first or first.group(1).upper() not in {"SELECT", "WITH"}:
        errors.append(ValidationIssue(lineno(flat[:20].strip()),
                                      "osquery rules must be SELECT/WITH queries"))
    stmts = [s for s in unq.split(";") if s.strip()]
    if len(stmts) > 1:
        errors.append(ValidationIssue(0, "multiple statements are not allowed"))
    if unq.count("(") != unq.count(")"):
        errors.append(ValidationIssue(0, "unbalanced parentheses"))
    if not re.search(r"\bFROM\b", unq, re.IGNORECASE):
        errors.append(ValidationIssue(0, "query has no FROM clause"))
    if re.match(r"\s*SELECT\s+FROM\b", unq, re.IGNORECASE):
        errors.append(ValidationIssue(0, "SELECT has no column list"))
    forbidden = re.search(
        r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|PRAGMA)\b", unq, re.IGNORECASE)
    if forbidden:
        errors.append(ValidationIssue(0, f"forbidden keyword '{forbidden.group(1).upper()}'"))
    return _result(errors)


# -- YARA -------------------------------------------------------------------

def _yara_mask(body: str) -> tuple[str, list[ValidationIssue]]:
    """Blank out strings, regexes-in-strings and comments, preserving offsets/newlines."""
    issues: list[ValidationIssue] = []
    out = list(body)
    i, n, line = 0, len(body), 1
    while i < n:
        ch = body[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch == '"':
            j = i + 1
            while j < n and body[j] != '"':
                if body[j] == "\\":
                    j += 1
                if j < n and body[j] == "\n":
                    issues.append(ValidationIssue(line, "unterminated string literal"))
                    break
                j += 1
            else:
                if j >= n:
                    issues.append(ValidationIssue(line, "unterminated string literal"))
            for k in range(i + 1, min(j, n)):
                out[k] = " " if body[k] != "\n" else "\n"
            i = j + 1
        elif body.startswith("//", i):
            while i < n and body[i] != "\n":
                out[i] = " "
                i += 1
        elif body.startswith("/*", i):
            end = body.find("*/", i + 2)
            end = n if end < 0 else end + 2
            if end == n and not body.endswith("*/"):
                issues.append(ValidationIssue(line, "unterminated block comment"))
            for k in range(i, end):
                if body[k] == "\n":
                    line += 1
                else:
                    out[k] = " "
            i = end
        else:
            i += 1
    return "".join(out), issues


def validate_yara(body: str) -> ValidationResult:
    masked, errors = _yara_mask(body)
    if errors:
        return _result(errors)
    if not masked.strip():
        return _result([ValidationIssue(0, "no rule found")])
    depth = 0
    for n, ln in enumerate(masked.splitlines(), 1):
        for ch in ln:
            depth += ch == "{"
            depth -= ch == "}"
            if depth < 0:
                return _result([ValidationIssue(n, "unmatched '}'")])
    if depth:
        errors.append(ValidationIssue(len(masked.splitlines()), "unbalanced braces: missing '}'"))
    headers = list(re.finditer(
        r"(?:^|\n)\s*((?:private|global)\s+)*rule\s+([A-Za-z_]\w*)\s*(?::[^{]*)?\{", masked))
    if not headers:
        errors.append(ValidationIssue(1, "no valid 'rule <identifier> {' declaration"))
        return _result(errors)
    names: set[str] = set()
    for idx, h in enumerate(headers):
        ln = masked.count("\n", 0, h.start(2)) + 1
        name = h.group(2)
        if name in names:
            errors.append(ValidationIssue(ln, f"duplicate rule name '{name}'"))
        names.add(name)
        end = headers[idx + 1].start() if idx + 1 < len(headers) else len(masked)
        section = masked[h.end():end]
        cm = re.search(r"\bcondition\s*:", section)
        if not cm:
            errors.append(ValidationIssue(ln, f"rule '{name}' has no condition section"))
            continue
        cond = section[cm.end():]
        if not cond.replace("}", "").strip():
            errors.append(ValidationIssue(ln, f"rule '{name}' has an empty condition"))
        defined = set(re.findall(r"(\$\w*)\s*=", section[:cm.start()]))
        for sigil, rest, star in set(re.findall(r"([$#@!])(\w+)(\*?)", cond)):
            ident = "$" + rest
            if star:
                if not any(d.startswith(ident) for d in defined):
                    errors.append(ValidationIssue(
                        ln, f"rule '{name}' condition pattern '{ident}*' matches no string"))
            elif ident not in defined:
                errors.append(ValidationIssue(
                    ln, f"rule '{name}' condition references undefined string '{ident}'"))
    errors.extend(_yara_compile_check(body))
    return _result(errors)


def _yara_compile_check(body: str) -> list[ValidationIssue]:
    try:
        import yara  # type: ignore[import-not-found]
    except ImportError:
        return []
    try:
        yara.compile(source=body)
    except Exception as exc:  # noqa: BLE001 - yara raises yara.SyntaxError/Error
        m = re.match(r"line (\d+): (.*)", str(exc))
        return [ValidationIssue(int(m.group(1)), m.group(2)) if m
                else ValidationIssue(0, f"yara: {exc}")]
    return []


# -- Dispatch ---------------------------------------------------------------

def validate_rule(fmt: str, body: str) -> ValidationResult:
    """Validate ``body`` for the given format name (a ``RuleFormat`` value). Never raises."""
    key = getattr(fmt, "value", fmt)
    try:
        if key == "suricata":
            res = validate_suricata(body)
            if res.ok:
                extra = _suricata_binary_check(body)
                if extra:
                    return _result(extra)
            return res
        if key == "waf":
            return validate_waf(body)
        if key == "sigma":
            return validate_sigma(body)
        if key == "osquery":
            return validate_osquery(body)
        if key == "yara":
            return validate_yara(body)
    except Exception as exc:  # noqa: BLE001 - validators must never raise
        return _result([ValidationIssue(0, f"validator error: {exc}")])
    return _result([ValidationIssue(0, f"unknown rule format '{key}'")])
