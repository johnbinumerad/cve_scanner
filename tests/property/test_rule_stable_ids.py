"""Property test for stable, deterministic rule identifiers.

**Validates: Requirements 14.8, 14.9**
"""
# Feature: cve-sentinel, Property 22: Rule identifiers are stable and deterministic
from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone

from hypothesis import given, settings
from hypothesis import strategies as st

from cve_sentinel.packs.schema import DetectionPack, PackRules, RuleEntry
from cve_sentinel.rules.generator import (
    RULE_NAMESPACE,
    RuleFormat,
    generate,
    rule_id,
)

_cve_ids = st.builds(
    lambda y, n: f"CVE-{y}-{n}",
    st.integers(1999, 2099),
    st.integers(1000, 9_999_999),
)
_names = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-. ", min_size=1, max_size=20)
_bodies = st.text(alphabet="abcdefghij klmnop0123456789;:\"()", min_size=1, max_size=40)
_times = st.datetimes(
    min_value=datetime(2000, 1, 1), max_value=datetime(2100, 1, 1), timezones=st.just(timezone.utc)
)
_fmts = st.sampled_from(list(RuleFormat))


@st.composite
def _packs(draw) -> DetectionPack:
    per_fmt: dict[str, list[RuleEntry]] = {}
    for fmt in RuleFormat:
        names = draw(st.lists(_names, max_size=4, unique=True))
        entries = [
            RuleEntry(
                name=n,
                body=draw(_bodies),
                variant=draw(st.sampled_from([None, "alert", "block"])),
            )
            for n in names
        ]
        per_fmt[fmt.value] = entries
    return DetectionPack(
        name="p", version="1", cve_ids=["CVE-2000-0001"], rules=PackRules(**per_fmt)
    )


def _snapshot(rules) -> dict[tuple[str, str], tuple[str, str, str]]:
    """(type, name) -> (rule_id, body, content_hash); timestamp metadata excluded."""
    return {(r.rule_type.value, r.name): (r.rule_id, r.body, r.content_hash) for r in rules}


def _shuffled_pack(pack: DetectionPack, seed: int) -> DetectionPack:
    rng = random.Random(seed)
    data = pack.rules.model_dump()
    for k in data:
        rng.shuffle(data[k])
    return pack.model_copy(update={"rules": PackRules(**data)})


@settings(max_examples=100, deadline=None)
@given(
    cve=_cve_ids,
    pack=_packs(),
    t1=_times,
    delta=st.timedeltas(min_value=timedelta(seconds=1), max_value=timedelta(days=3650)),
    seed=st.integers(0, 2**32 - 1),
    formats=st.one_of(st.none(), st.sets(_fmts, min_size=1)),
)
def test_regeneration_yields_identical_ids_and_bodies(cve, pack, t1, delta, seed, formats):
    t2 = t1 + delta if t1 + delta < datetime(2200, 1, 1, tzinfo=timezone.utc) else t1 - delta
    a = generate(cve, pack, None, formats, t1)
    b = generate(cve, _shuffled_pack(pack, seed), None, formats, t2)

    assert _snapshot(a) == _snapshot(b)
    assert len(a) == len(b)
    # ids are unique within a run (distinct type/name pairs)
    assert len({r.rule_id for r in a}) == len(a)
    # bodies never carry the timestamp; only metadata does
    for r in a:
        assert t1.isoformat() not in r.body
        assert r.metadata["generated"] == t1.isoformat()
    for r in b:
        assert r.metadata["generated"] == t2.isoformat()


@settings(max_examples=100, deadline=None)
@given(cve=_cve_ids, fmt=_fmts, name=_names, other=_names)
def test_rule_id_is_pure_function_of_cve_type_name(cve, fmt, name, other):
    rid = rule_id(cve, fmt.value, name)
    assert rid == rule_id(cve, fmt.value, name)
    assert rid == str(uuid.uuid5(RULE_NAMESPACE, f"{cve}|{fmt.value}|{name}"))
    if other != name:
        assert rid != rule_id(cve, fmt.value, other)
    other_fmt = next(f for f in RuleFormat if f is not fmt)
    assert rid != rule_id(cve, other_fmt.value, name)
