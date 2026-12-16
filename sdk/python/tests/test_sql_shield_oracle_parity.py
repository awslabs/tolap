"""The live-verified shield text, pinned for every SDK.

``tests/integration/test_sql_shield_oracle.py`` runs every query in
``fixtures/enforcement/sql-shield-oracle.json`` against real PostgreSQL and MySQL **with
the pre-execution check bypassed** and asserts that nothing the policy withholds comes
back. That proves the exact SQL the shield emits for those attack shapes is safe.

``sql-shield-oracle-expected.json`` records that SQL, so the proof binds all three SDKs:
the TypeScript and .NET runners read the same file and must emit the same bytes. Without
it their shield would only be as verified as the 77-case ``sql-shield.json`` fixture,
while the attack shapes -- whole-row references, ``to_json(p)``, ``p.row_to_json``,
``json_agg``, derived column alias lists -- live here.

This module asserts the file still matches what this SDK emits, so that a deliberate
change to the shield's output shows up as a diff to regenerate (and re-verify live)
rather than as a file quietly describing behaviour no SDK has any more.
"""

from __future__ import annotations

import pytest

from conftest import load_fixture
from tolap_core.serialization import deserialize_effective_policy
from tolap_core.sql_rewriter import _resolve_profile
from tolap_core.sql_shield import normalize_table_columns, shield_query

CORPUS = load_fixture("enforcement/sql-shield-oracle.json")
EXPECTED = load_fixture("enforcement/sql-shield-oracle-expected.json")
POLICY = deserialize_effective_policy(CORPUS["policy"])
TABLE_COLUMNS = {**CORPUS["tableColumns"], "public.patients": CORPUS["tableColumns"]["patients"]}
COLUMNS = normalize_table_columns(TABLE_COLUMNS)
EXPECTED_CASE_COUNT = 146


def test_the_expectation_file_covers_every_case_and_dialect() -> None:
    assert len(EXPECTED["cases"]) == EXPECTED_CASE_COUNT
    pairs = {(c["name"], c["dialect"]) for c in EXPECTED["cases"]}
    assert len(pairs) == EXPECTED_CASE_COUNT
    assert pairs == {(c["name"], d) for c in CORPUS["cases"] for d in c["dialects"]}


@pytest.mark.parametrize(
    "case", EXPECTED["cases"], ids=lambda c: f"{c['name']}|{c['dialect']}"
)
def test_the_shield_emits_the_text_the_live_suite_verified(case: dict) -> None:
    result = shield_query(case["query"], POLICY, COLUMNS, _resolve_profile(case["dialect"]))
    if "shielded" in case:
        assert result.query == case["shielded"]
        assert list(result.post_masked_columns) == case["postMaskedColumns"]
    else:
        assert result.query is None
        assert result.denial_reason == case["reason"]
