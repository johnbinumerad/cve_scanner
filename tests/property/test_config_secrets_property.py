"""Property test for secret rejection in config files."""
from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.config.loader import SECRET_KEY_PATTERN, ConfigError, reject_secrets

_safe_key = st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=1, max_size=10).filter(
    lambda k: not SECRET_KEY_PATTERN.search(k)
)
_secret_word = st.sampled_from(
    ["password", "passwd", "secret", "token", "api_key", "api-key", "apikey",
     "credential", "private_key", "access-key", "auth"]
).flatmap(lambda w: st.sampled_from([w, w.upper(), w.title()]))
_secret_key = st.tuples(st.sampled_from(["", "my_", "x"]), _secret_word, st.sampled_from(["", "_v2", "s"])).map(
    "".join
)
_leaf = st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=10))


def _safe_tree():
    return st.recursive(
        _leaf,
        lambda children: st.dictionaries(_safe_key, children, max_size=3),
        max_leaves=8,
    )


@st.composite
def _config_with_secret(draw):
    """Build a safe config and plant a secret key at a random depth; return (cfg, path)."""
    parents = draw(st.lists(_safe_key, max_size=3))
    secret = draw(_secret_key)
    value = draw(_safe_tree())
    node: dict = {secret: value}
    for p in reversed(parents):
        node = {p: node}
    # Add safe sibling noise at top level (distinct from the root key).
    noise = draw(st.dictionaries(_safe_key, _safe_tree(), max_size=3))
    root = dict(noise)
    root.update(node)
    return root, ".".join([*parents, secret])


# Feature: cve-sentinel, Property 31: Secrets are rejected from the config file
# **Validates: Requirements 21.6, 4.6**
@settings(max_examples=100)
@given(_config_with_secret())
def test_secret_key_at_any_depth_raises_config_error(case):
    cfg, path = case
    with pytest.raises(ConfigError) as exc:
        reject_secrets(cfg)
    # The error names a secret-looking key path that exists in the config.
    assert SECRET_KEY_PATTERN.search(exc.value.key_path.split(".")[-1])
    node = cfg
    for part in exc.value.key_path.split("."):
        assert part in node
        node = node[part]
    assert exc.value.key_path in str(exc.value)


# Feature: cve-sentinel, Property 31: Secrets are rejected from the config file
# **Validates: Requirements 21.6, 4.6**
@settings(max_examples=100)
@given(st.dictionaries(_safe_key, _safe_tree(), max_size=5))
def test_config_without_secret_keys_passes(cfg):
    reject_secrets(cfg)
