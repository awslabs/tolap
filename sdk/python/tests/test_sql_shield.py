"""The SQL shield: every table a query reads becomes a subquery holding only what the
policy allows.

The shared fixture ``fixtures/enforcement/sql-shield.json`` pins the exact shielded text
in all three SDKs. The tests below it cover what a fixture cannot: inputs the schema
forbids but an SDK must still survive, the table locator's own properties, and the
contract that shielding is never skipped silently. The live counterpart is
``tests/integration/test_sql_shield_oracle.py``.
"""

from __future__ import annotations

import pytest

from conftest import load_fixture
from tolap_core.enums import MaskType
from tolap_core.models import MaskingParameters, MaskingRule
from tolap_core.serialization import deserialize_effective_policy
from tolap_core.sql_references import find_base_tables
from tolap_core.sql_rewriter import (
    SqlDialect,
    SqlEnforcementMode,
    _quote,
    _resolve_profile,
    prepare_sql_query,
)
from tolap_core.sql_shield import (
    SHIELD_REASON_PREFIX,
    _mask_expression,
    normalize_table_columns,
    shield_query,
)

FIXTURE = load_fixture("enforcement/sql-shield.json")
POLICIES = {entry["name"]: entry["policy"] for entry in FIXTURE["policies"]}
EXPECTED_CASE_COUNT = 77
COLUMNS = FIXTURE["tableColumns"]


def _policy(name: str = "main"):
    return deserialize_effective_policy(POLICIES[name])


def test_the_fixture_case_count_is_pinned() -> None:
    assert len(FIXTURE["cases"]) == EXPECTED_CASE_COUNT
    assert len({c["name"] for c in FIXTURE["cases"]}) == EXPECTED_CASE_COUNT


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_shared_fixture(case: dict) -> None:
    policy = deserialize_effective_policy(POLICIES[case["policy"]])
    filters = policy.object_rules.row_filters or [] if policy.object_rules else []
    expected = case["expected"]

    def run():
        return prepare_sql_query(
            case["query"],
            policy,
            dialect=case["dialect"],
            mode=case.get("mode"),
            table_columns=case.get("tableColumns", COLUMNS),
        )

    if expected.get("throws"):
        with pytest.raises(ValueError):
            run()
        return
    prep = run()
    assert prep.allowed is expected["allowed"], prep.denial_reason
    if not expected["allowed"]:
        assert prep.denial_reason == expected["reason"]
        assert prep.query == case["query"]
        return
    assert prep.query == expected["query"]
    assert prep.shielded and prep.rewritten
    assert [filters.index(f) for f in prep.unpushable_filters] == expected["unpushableFilters"]
    assert prep.post_masked_columns == expected["postMaskedColumns"]


# -- shielding is never skipped -------------------------------------------------------


def test_the_shield_is_required_unless_the_caller_opts_out() -> None:
    # The whole point of the default: an unshielded query is a decision stated at the call
    # site, never one reached by leaving an argument out.
    with pytest.raises(ValueError, match="table_columns is required"):
        prepare_sql_query("SELECT * FROM patients", _policy(), dialect="postgres")


def test_an_explicit_opt_out_prepares_an_unshielded_query() -> None:
    prep = prepare_sql_query(
        "SELECT * FROM patients", _policy(), dialect="postgres", allow_unshielded=True
    )
    assert prep.allowed and not prep.shielded
    assert prep.post_masked_columns == []
    assert "(SELECT" not in prep.query


def test_asking_for_both_at_once_raises() -> None:
    # Contradictory rather than merely redundant: one shields, the other accepts no shield.
    with pytest.raises(ValueError, match="one or the other"):
        prepare_sql_query(
            "SELECT * FROM patients",
            _policy(),
            dialect="postgres",
            table_columns=COLUMNS,
            allow_unshielded=True,
        )


def test_post_only_cannot_shield_so_it_must_opt_out_too() -> None:
    # post_only is exposed to the same leak class the shield closes, so it says so rather
    # than inheriting the weaker guarantee silently.
    with pytest.raises(ValueError, match="no table can be shielded"):
        prepare_sql_query(
            "SELECT * FROM patients",
            _policy(),
            dialect="postgres",
            mode=SqlEnforcementMode.post_only,
        )
    prep = prepare_sql_query(
        "SELECT * FROM patients",
        _policy(),
        dialect="postgres",
        mode=SqlEnforcementMode.post_only,
        allow_unshielded=True,
    )
    assert prep.allowed and not prep.shielded and not prep.rewritten


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"mode": SqlEnforcementMode.post_only},
        {"table_columns": COLUMNS, "allow_unshielded": True},
    ],
)
def test_the_gate_raises_before_any_check_runs(kwargs) -> None:
    # Even for a query every check would refuse: the configuration error comes first, so a
    # caller cannot discover the requirement only on the queries that happen to be denied.
    with pytest.raises(ValueError):
        prepare_sql_query("SELECT ssn FROM diagnoses", _policy(), dialect="postgres", **kwargs)


def test_post_only_with_table_columns_raises_before_any_check() -> None:
    # Even for a query the checks would refuse: the configuration error comes first.
    with pytest.raises(ValueError, match="post_only"):
        prepare_sql_query(
            "SELECT ssn FROM patients",
            _policy(),
            dialect="postgres",
            mode=SqlEnforcementMode.post_only,
            table_columns=COLUMNS,
        )


@pytest.mark.parametrize(
    "table_columns",
    [
        ["patients"],
        {"patients": None},
        {"patients": 5},
        {"patients": b"id"},
        {"patients": ["id", 5]},
        {"patients": ["id", "x\x00"]},
        {"patients": ["id", "x\x7f"]},
        {5: ["id"]},
        {"": ["id"]},
        {"public.patients": ["id"], "PUBLIC.PATIENTS": ["id"]},
    ],
)
def test_malformed_table_columns_raise(table_columns) -> None:
    with pytest.raises(ValueError):
        prepare_sql_query("SELECT * FROM patients", _policy(), dialect="postgres", table_columns=table_columns)


def test_any_iterable_of_names_is_accepted() -> None:
    columns = {"patients": ("id", "region"), "encounters": iter(["id", "region"])}
    prep = prepare_sql_query("SELECT * FROM patients", _policy(), dialect="postgres", table_columns=columns)
    assert prep.allowed and prep.shielded


def test_a_refused_query_is_returned_untouched() -> None:
    query = "SELECT * FROM orders"
    policy = deserialize_effective_policy({"version": "1.0", "permissions": {"canQuery": True}})
    prep = prepare_sql_query(query, policy, dialect="postgres", table_columns=COLUMNS)
    assert not prep.allowed
    assert prep.denial_reason.startswith(SHIELD_REASON_PREFIX)
    assert prep.query == query


def test_the_pre_check_still_runs_first() -> None:
    # Shielding would neutralise this query, but the pre-execution check refuses it
    # first: the shield adds to the checks, it relaxes none of them.
    prep = prepare_sql_query("SELECT p FROM patients p", _policy(), dialect="postgres", table_columns=COLUMNS)
    assert not prep.allowed
    assert "whole-row reference" in prep.denial_reason


# -- masks the schema forbids, which an SDK must still survive ---------------------------


def _shield(policy_dict: dict, query: str = "SELECT email FROM patients", dialect="postgres"):
    policy = deserialize_effective_policy(policy_dict)
    return shield_query(query, policy, normalize_table_columns(COLUMNS), _resolve_profile(dialect))


def _with_masks(*masks: dict) -> dict:
    return {
        "version": "1.0",
        "permissions": {"canQuery": True},
        "objectRules": {"fieldRules": {"maskedFields": list(masks)}},
    }


@pytest.mark.parametrize("mask_char", ["**", "ab", "'", "\\", "\n"])
def test_a_mask_character_with_no_safe_sql_form_is_left_to_the_pipeline(mask_char) -> None:
    result = _shield(_with_masks({"field": "email", "maskType": "full", "parameters": {"maskChar": mask_char}}))
    assert result.query is not None
    assert result.post_masked_columns == ["patients.email"]
    assert '"email",' in result.query or '"email" ' in result.query


def test_a_negative_show_count_masks_in_full() -> None:
    rule = MaskingRule("v", MaskType.partial, MaskingParameters(show_first=-2, show_last=1))
    profile = _resolve_profile("postgres")
    assert _mask_expression(rule, '"v"', profile) == "REPEAT('*', CHAR_LENGTH(CAST(\"v\" AS TEXT)))"


@pytest.mark.parametrize("show", [True, 1.5, "2"])
def test_a_show_count_that_is_not_an_integer_is_left_to_the_pipeline(show) -> None:
    rule = MaskingRule("v", MaskType.partial, MaskingParameters(show_first=show))
    assert _mask_expression(rule, '"v"', _resolve_profile("postgres")) is None


def test_hash_is_never_written_into_sql() -> None:
    for algorithm in (None, "sha256", "sha512", "blake2b", "md5"):
        params = MaskingParameters(algorithm=algorithm) if algorithm else None
        rule = MaskingRule("v", MaskType.hash, params)
        for dialect in SqlDialect:
            assert _mask_expression(rule, '"v"', _resolve_profile(dialect)) is None


@pytest.mark.parametrize("dialect", ["ansi", "trino", "sqlserver"])
def test_masks_are_written_in_sql_only_for_postgres_and_mysql(dialect) -> None:
    rule = MaskingRule("v", MaskType.full)
    profile = _resolve_profile(dialect)
    assert _mask_expression(rule, _quote("v", profile), profile) is None


def test_hidden_wins_over_masked() -> None:
    policy = _with_masks({"field": "email", "maskType": "full"})
    policy["objectRules"]["fieldRules"]["hiddenFields"] = ["email"]
    result = _shield(policy, "SELECT id FROM patients")
    assert result.query is not None and "email" not in result.query
    assert result.post_masked_columns == []


def test_a_masked_column_a_filter_compares_stays_unmasked_for_the_pipeline() -> None:
    policy = _with_masks({"field": "email", "maskType": "full"})
    policy["objectRules"]["rowFilters"] = [{"field": "patients.email", "operator": "isNotNull"}]
    result = _shield(policy, "SELECT id, email FROM patients")
    assert result.post_masked_columns == ["patients.email"]
    assert 'WHERE ("email" IS NOT NULL)' in result.query


def test_a_filter_qualified_with_another_table_does_not_mask_or_filter_this_one() -> None:
    policy = _with_masks({"field": "email", "maskType": "full"})
    policy["objectRules"]["rowFilters"] = [{"field": "encounters.email", "operator": "isNotNull"}]
    result = _shield(policy, "SELECT id FROM patients")
    assert result.post_masked_columns == []
    assert "WHERE" not in result.query


def test_every_column_hidden_refuses() -> None:
    policy = {
        "version": "1.0",
        "permissions": {"canQuery": True},
        "objectRules": {"fieldRules": {"allowedFields": []}},
    }
    result = _shield(policy, "SELECT 1 FROM patients")
    assert result.query is None
    assert "no column of patients visible" in result.denial_reason


def test_the_shield_alone_refuses_a_hidden_table_by_qualified_name() -> None:
    policy = {
        "version": "1.0",
        "permissions": {"canQuery": True},
        "objectRules": {"hiddenObjects": ["public.diagnoses"]},
    }
    result = _shield(policy, "SELECT * FROM public.diagnoses")
    assert result.query is None and result.denial_reason.endswith("object is hidden")


def test_an_unaliased_quoted_name_holding_a_dot_refuses() -> None:
    columns = normalize_table_columns({"public.patients": ["id"]})
    policy = deserialize_effective_policy({"version": "1.0", "permissions": {"canQuery": True}})
    result = shield_query('SELECT * FROM "public.patients"', policy, columns, _resolve_profile("postgres"))
    assert result.query is None


# -- findings from the adversarial review -----------------------------------------------


def test_a_null_policy_is_refused_rather_than_treated_as_unrestricted() -> None:
    # Structural mode is asked for, never inferred from a missing policy: inferring it
    # turned a caller's bug into a blanket allow from the function whose job is to deny.
    from tolap_core.sql_references import validate_query_references

    with pytest.raises(ValueError, match="requires a policy"):
        validate_query_references("SELECT ssn FROM diagnoses", None)  # type: ignore[arg-type]


def test_structural_mode_still_locates_tables_without_a_policy() -> None:
    assert [t.path for t in find_base_tables("SELECT p FROM patients p")] == [("patients",)]


def test_a_filter_one_table_cannot_push_is_reported_even_when_another_can() -> None:
    # Two columns differing only in case make the filter's column ambiguous for that
    # table. Reported rather than skipped: a filter counted as fully pushed down while one
    # table's subquery carries no condition is exactly the claim an integrator relies on.
    policy = deserialize_effective_policy(
        {
            "version": "1.0",
            "permissions": {"canQuery": True},
            "objectRules": {"rowFilters": [{"field": "status", "operator": "equals", "value": "active"}]},
        }
    )
    columns = normalize_table_columns(
        {"patients": ["id", "Status", "status"], "encounters": ["id", "patient_id", "status"]}
    )
    result = shield_query(
        "SELECT p.id FROM patients p JOIN encounters e ON e.patient_id = p.id",
        policy,
        columns,
        _resolve_profile("postgres"),
    )
    assert result.query is not None
    patients, encounters = result.query.split("JOIN")
    assert '"status" =' not in patients
    assert '"status" =' in encounters
    assert [f.field for f in result.unpushable_filters] == ["status"]


def test_a_non_ascii_column_name_refuses_rather_than_folding_ambiguously() -> None:
    # The filter-to-column match folds ASCII only, as _object_qualifier does and for the
    # same reason (a full Unicode fold maps this name differently per runtime). That
    # divergence cannot be reached through the shield in any case: the column goes into
    # the subquery, the lexer re-reads the shielded text, and a non-ASCII identifier is
    # refused -- so the query fails closed rather than being shielded inconsistently.
    policy = deserialize_effective_policy(
        {
            "version": "1.0",
            "permissions": {"canQuery": True},
            "objectRules": {"rowFilters": [{"field": "\u0130d", "operator": "equals", "value": "x"}]},
        }
    )
    result = shield_query(
        "SELECT id FROM patients",
        policy,
        normalize_table_columns({"patients": ["id", "\u0130d"]}),
        _resolve_profile("postgres"),
    )
    assert result.query is None
    assert "non-ASCII identifier" in result.denial_reason


def test_a_mask_character_outside_the_bmp_is_written_in_sql() -> None:
    # One character to the schema's maxLength and to _apply_mask, so one character here.
    rule = MaskingRule("v", MaskType.full, MaskingParameters(mask_char="\U0001f600"))
    expression = _mask_expression(rule, '"v"', _resolve_profile("postgres"))
    assert expression == "REPEAT('\U0001f600', CHAR_LENGTH(CAST(\"v\" AS TEXT)))"


@pytest.mark.parametrize("value", ["false", "", 0, 1, None])
def test_the_opt_out_must_be_a_bool_not_merely_truthy(value) -> None:
    # A caller plumbing this from configuration must not opt out with the string "false".
    with pytest.raises(ValueError, match="must be True or False"):
        prepare_sql_query(
            "SELECT * FROM patients", _policy(), dialect="postgres", allow_unshielded=value
        )


# -- the table locator ----------------------------------------------------------------


def test_the_locator_finds_every_from_item_once() -> None:
    query = "SELECT * FROM a x JOIN (SELECT * FROM b) d ON d.id = x.id, c"
    tables = find_base_tables(query)
    assert [query[t.start : t.end] for t in tables] == ["a", "b", "c"]
    assert [t.aliased for t in tables] == [True, False, False]


def test_the_locator_keeps_qualifiers_and_comments_in_the_name() -> None:
    query = "SELECT * FROM public /* c */ . patients p"
    (table,) = find_base_tables(query)
    assert query[table.start : table.end] == "public /* c */ . patients"
    assert table.path == ("public", "patients")


@pytest.mark.parametrize(
    "query",
    [
        "SELECT id FROM patients /*! , diagnoses */",
        "SELECT 'a\\' FROM diagnoses -- ' FROM patients",
        "SELECT id FROM patients -- x\n, diagnoses",
    ],
)
def test_the_locator_refuses_tables_some_engines_do_not_see(query) -> None:
    try:
        tables = find_base_tables(query)
    except ValueError:
        return
    # Where every engine agrees, every engine sees the same tables.
    assert all(t.path[-1] in ("patients", "diagnoses") for t in tables)
    assert query.count("diagnoses") == 0 or any(t.path[-1] == "diagnoses" for t in tables)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT (SELECT ssn FROM patients) FROM patients p, encounters e",
        "SELECT * FROM patients WHERE id IN (SELECT id FROM diagnoses)",
        "WITH x AS (SELECT * FROM diagnoses) SELECT * FROM x",
        "SELECT * FROM patients UNION SELECT * FROM diagnoses",
        "SELECT * FROM patients, LATERAL (SELECT * FROM diagnoses) d",
        "SELECT * FROM generate_series(1, 3)",
        "SELECT query_to_xml('select * from diagnoses', true, false, '') FROM patients",
        "SELECT * FROM (TABLE diagnoses) d",
        "SELECT * FROM ONLY patients",
        "SELECT * FROM patients TABLESAMPLE SYSTEM (100)",
        "SELECT * FROM patients; SELECT * FROM diagnoses",
        "INSERT INTO patients SELECT * FROM diagnoses",
    ],
)
def test_the_locator_refuses_what_could_hide_a_table(query) -> None:
    with pytest.raises(ValueError):
        find_base_tables(query)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT p FROM patients p",
        "SELECT to_json(p) FROM patients p",
        "SELECT ROW(p.*) FROM patients p",
        "SELECT * FROM patients ORDER BY 4",
        "SELECT x FROM (SELECT * FROM patients) d(a, b, c, x)",
    ],
)
def test_the_locator_accepts_what_reads_no_table(query) -> None:
    # Refused by the pre-execution check for what they return, these read no further
    # table, so the shield can neutralise them -- which the live oracle proves.
    assert [t.path for t in find_base_tables(query)] == [("patients",)]


@pytest.mark.parametrize("bad", ["d()", "d(a,)", "d(a b)", "d(1)", "d(a, (b))"])
def test_a_malformed_column_alias_list_is_refused(bad) -> None:
    with pytest.raises(ValueError):
        find_base_tables(f"SELECT * FROM (SELECT * FROM patients) {bad}")
