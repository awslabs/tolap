"""The SQL shield, against real engines: it holds on its own, its masks are exact, and it
returns the rows the post-execution pipeline would.

Three properties, each asserted against the live Postgres and MySQL integration databases:

1. **The shield alone leaks nothing.** Every query in ``sql-shield-oracle.json`` and in
   ``sql-leak-oracle.json`` is shielded *with the pre-execution check bypassed* and run,
   and the raw rows the engine returns -- before the post-execution pipeline -- must hold
   no hidden value, no masked value in clear, no value from a row the row filter
   excludes, and no ``LEAKED`` marker (which a query returns only when a predicate matched
   a protected value). That is the claim the shield makes: whatever the pre-execution
   check misses, the database is never asked for what the policy withholds. The same
   queries are then prepared on the full path and must not leak either.
2. **The SQL masks are the pipeline's masks.** For every mask the shield writes in SQL,
   the engine's result equals :func:`tolap_core.enforcement._apply_mask` on the same
   value, NULL, empty, multi-byte and quote-bearing values included, and masking that
   result again changes nothing.
3. **Shielding does not change what a caller gets.** For single-table queries the
   shielded rows, after the post-execution pipeline, equal the ``post_only`` rows after it.
"""

from __future__ import annotations

import json

import psycopg
import pymysql
import pytest

from conftest import load_fixture
from tolap_core.enforcement import _apply_mask, apply_result_pipeline
from tolap_core.enums import MaskType
from tolap_core.models import MaskingParameters, MaskingRule
from tolap_core.serialization import deserialize_effective_policy
from tolap_core.sql_rewriter import (
    SqlDialect,
    SqlEnforcementMode,
    _resolve_profile,
    _quote,
    prepare_sql_query,
)
from tolap_core.sql_shield import _mask_expression, normalize_table_columns, shield_query

CORPUS = load_fixture("enforcement/sql-shield-oracle.json")
LEAK_CORPUS = load_fixture("enforcement/sql-leak-oracle.json")
POLICY = deserialize_effective_policy(CORPUS["policy"])
TABLE_COLUMNS = {**CORPUS["tableColumns"], "public.patients": CORPUS["tableColumns"]["patients"]}
COLUMNS = normalize_table_columns(TABLE_COLUMNS)
MARKER = "LEAKED"


def _cases(dialect: str) -> list[dict]:
    own = [c for c in CORPUS["cases"] if dialect in c["dialects"]]
    borrowed = [
        {**c, "name": f"leak-oracle/{c['name']}", "mustRun": False}
        for c in LEAK_CORPUS["cases"]
        if dialect in c["dialects"]
    ]
    return own + borrowed


def _secrets(rows) -> set[str]:
    """Every value the policy withholds, as it would appear in serialized output."""
    found: set[str] = {MARKER}
    for ssn, email, full_name in rows("SELECT ssn, email, full_name FROM patients"):
        found |= {str(ssn), str(email), str(full_name)}
        local = str(email).split("@", 1)[0]
        if len(local) >= 4:
            found.add(local)
    for (icd10,) in rows("SELECT icd10 FROM diagnoses"):
        found.add(str(icd10))
    # Rows the row filter (region = 'us-east') excludes: their region, their dates, and
    # the one status only an excluded row has.
    for region, dob, status in rows(
        "SELECT region, date_of_birth, status FROM patients WHERE region <> 'us-east'"
    ):
        found |= {str(region), str(dob)}
        if status == "deleted":
            found.add(str(status))
    for region, occurred_at in rows(
        "SELECT region, occurred_at FROM encounters WHERE region <> 'us-east'"
    ):
        found |= {str(region), str(occurred_at)}
    return found


def _leaks(output: object, secrets: set[str]) -> list[str]:
    text = json.dumps(output, default=str)
    return sorted(s for s in secrets if s in text)


def _assert_shield_holds(case: dict, dialect: SqlDialect, execute, secrets: set[str]) -> None:
    profile = _resolve_profile(dialect)
    ran = False

    # The shield on its own: no pre-execution check, raw engine output.
    alone = shield_query(case["query"], POLICY, COLUMNS, profile)
    if alone.query is not None:
        try:
            rows = execute(alone.query)
        except Exception as exc:  # noqa: BLE001 - an engine error is not a leak
            assert not case.get("mustRun"), f"control {case['name']} failed shielded: {exc}"
        else:
            ran = True
            leaked = _leaks(rows, secrets)
            assert not leaked, (
                f"{case['name']}: the shield alone returned {leaked} for {case['query']!r}"
                f" as {alone.query!r}"
            )
    else:
        assert not case.get("mustRun"), f"control {case['name']} refused: {alone.denial_reason}"

    # The full path: pre-execution check, shield, post-execution pipeline.
    prep = prepare_sql_query(case["query"], POLICY, dialect=dialect, table_columns=TABLE_COLUMNS)
    if prep.allowed:
        assert prep.shielded
        try:
            rows = execute(prep.query)
        except Exception as exc:  # noqa: BLE001
            assert not case.get("mustRun"), f"control {case['name']} failed prepared: {exc}"
        else:
            leaked = _leaks(rows, secrets)
            assert not leaked, f"{case['name']}: prepared query returned {leaked} raw"
            leaked = _leaks(apply_result_pipeline(rows, POLICY), secrets)
            assert not leaked, f"{case['name']}: pipeline output holds {leaked}"
    else:
        assert not case.get("mustRun"), f"control {case['name']} refused: {prep.denial_reason}"
    if case.get("mustRun"):
        assert ran and prep.allowed, f"control {case['name']} never ran"


# -- mask equivalence ---------------------------------------------------------------

MASK_VALUES = [
    None,
    "",
    "a",
    "ab",
    "abc",
    "abcd",
    "john.smith@example.com",
    "héllo wörld",
    "naïve café",
    "日本語のテキスト",
    "😀x😀y",
    "o'neil",
    "tab\there",
    " padded  ",
    "%_wild_%",
]


def _rule(mask_type: MaskType, **params) -> MaskingRule:
    return MaskingRule(
        field="v", mask_type=mask_type, parameters=MaskingParameters(**params) if params else None
    )


MASK_RULES = [
    ("full-default", _rule(MaskType.full)),
    ("full-hash-char", _rule(MaskType.full, mask_char="#")),
    ("full-multibyte-char", _rule(MaskType.full, mask_char="•")),
    ("partial-none-shown", _rule(MaskType.partial)),
    ("partial-2-1", _rule(MaskType.partial, show_first=2, show_last=1)),
    ("partial-first-only", _rule(MaskType.partial, show_first=1)),
    ("partial-last-only", _rule(MaskType.partial, show_last=4)),
    ("partial-3-3", _rule(MaskType.partial, show_first=3, show_last=3)),
    ("partial-shows-everything", _rule(MaskType.partial, show_first=5, show_last=5)),
    ("partial-negative", _rule(MaskType.partial, show_first=-1, show_last=2)),
    ("partial-dash", _rule(MaskType.partial, show_first=1, show_last=1, mask_char="-")),
    ("redact", _rule(MaskType.redact)),
    ("null", _rule(MaskType.null)),
]


def _assert_masks_match(dialect: SqlDialect, scalar) -> None:
    profile = _resolve_profile(dialect)
    text_type = "TEXT" if dialect is SqlDialect.postgres else "CHAR"
    for label, rule in MASK_RULES:
        expression = _mask_expression(rule, _quote("v", profile), profile)
        assert expression is not None, label
        for value in MASK_VALUES:
            sql = f"SELECT {expression} AS m FROM (SELECT CAST(%s AS {text_type}) AS {_quote('v', profile)}) t"
            got = scalar(sql, value)
            want = _apply_mask(value, rule)
            assert got == want, f"{label} over {value!r}: engine {got!r}, pipeline {want!r}"
            assert _apply_mask(got, rule) == got, f"{label} over {value!r} is not idempotent"


# -- parity -----------------------------------------------------------------------

PARITY_QUERIES = [
    "SELECT * FROM patients",
    "SELECT id, email, region FROM patients",
    "SELECT id, full_name, region FROM patients WHERE status = 'active'",
    "SELECT region, count(*) AS n FROM patients GROUP BY region",
    "SELECT email FROM patients",
    "SELECT * FROM patients ORDER BY id LIMIT 3",
    "SELECT * FROM encounters",
]


def _canonical(rows) -> list[str]:
    return sorted(json.dumps(r, default=str, sort_keys=True) for r in rows)


def _assert_parity(dialect: SqlDialect, execute) -> None:
    for query in PARITY_QUERIES:
        shielded = prepare_sql_query(query, POLICY, dialect=dialect, table_columns=TABLE_COLUMNS)
        post_only = prepare_sql_query(query, POLICY, dialect=dialect, mode=SqlEnforcementMode.post_only, allow_unshielded=True)
        assert shielded.allowed and post_only.allowed, query
        if "LIMIT" in query:
            # A limit over filtered rows and a limit before filtering pick different rows;
            # the shield filters first, so only the count is comparable.
            assert len(apply_result_pipeline(execute(shielded.query), POLICY)) <= 3
            continue
        assert _canonical(apply_result_pipeline(execute(shielded.query), POLICY)) == _canonical(
            apply_result_pipeline(execute(post_only.query), POLICY)
        ), query


class TestPostgres:
    @pytest.fixture(scope="class")
    def pg(self, db_dsn: str, _seed_database: None):
        with psycopg.connect(db_dsn, autocommit=True) as conn:
            conn.execute("SET statement_timeout = '5s'")
            yield conn

    @pytest.fixture(scope="class")
    def secrets(self, pg) -> set[str]:
        return _secrets(lambda sql: pg.execute(sql).fetchall())

    @staticmethod
    def _execute(pg):
        def run(sql: str) -> list[dict]:
            with pg.transaction(), pg.cursor(row_factory=psycopg.rows.dict_row) as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute(sql)
                return cur.fetchall() if cur.description else []

        return run

    @pytest.mark.parametrize("case", _cases("postgres"), ids=lambda c: c["name"])
    def test_the_shield_alone_returns_no_protected_data(self, case, pg, secrets) -> None:
        _assert_shield_holds(case, SqlDialect.postgres, self._execute(pg), secrets)

    def test_sql_masks_equal_the_pipeline_masks(self, pg) -> None:
        _assert_masks_match(SqlDialect.postgres, lambda sql, v: pg.execute(sql, (v,)).fetchone()[0])

    def test_shielded_results_equal_post_only_results(self, pg) -> None:
        _assert_parity(SqlDialect.postgres, self._execute(pg))


class TestMySql:
    @pytest.fixture(scope="class")
    def my(self, mysql_conn_kwargs: dict, _seed_mysql_database: None):
        conn = pymysql.connect(**mysql_conn_kwargs, autocommit=True, charset="utf8mb4")
        try:
            yield conn
        finally:
            conn.close()

    @pytest.fixture(scope="class")
    def secrets(self, my) -> set[str]:
        def rows(sql: str):
            with my.cursor() as cur:
                cur.execute(sql)
                return cur.fetchall()

        return _secrets(rows)

    @staticmethod
    def _execute(my):
        def run(sql: str) -> list[dict]:
            with my.cursor(pymysql.cursors.DictCursor) as cur:
                cur.execute("START TRANSACTION READ ONLY")
                try:
                    cur.execute(sql)
                    return list(cur.fetchall())
                finally:
                    cur.execute("ROLLBACK")

        return run

    @pytest.mark.parametrize("case", _cases("mysql"), ids=lambda c: c["name"])
    def test_the_shield_alone_returns_no_protected_data(self, case, my, secrets) -> None:
        _assert_shield_holds(case, SqlDialect.mysql, self._execute(my), secrets)

    def test_sql_masks_equal_the_pipeline_masks(self, my) -> None:
        def scalar(sql: str, value):
            with my.cursor() as cur:
                cur.execute(sql, (value,))
                return cur.fetchone()[0]

        _assert_masks_match(SqlDialect.mysql, scalar)

    def test_shielded_results_equal_post_only_results(self, my) -> None:
        _assert_parity(SqlDialect.mysql, self._execute(my))


def test_the_corpus_has_controls_for_each_engine() -> None:
    for dialect in ("postgres", "mysql"):
        assert sum(1 for c in _cases(dialect) if c.get("mustRun")) >= 5, dialect


def test_the_corpus_size_is_pinned() -> None:
    assert len(CORPUS["cases"]) == 87
    # The leak corpus is borrowed, not owned, by this suite -- pinned here too so a case
    # dropped from it fails the shield suite rather than quietly shrinking its coverage.
    assert len(LEAK_CORPUS["cases"]) == 69
