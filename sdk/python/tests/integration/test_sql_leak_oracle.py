"""The SQL leak oracle: nothing a query is allowed to run may return protected data.

The per-construct checks pin what the pre-check *decides*. This suite pins what the
*engine returns*. Each case in ``fixtures/enforcement/sql-leak-oracle.json`` is prepared
under the fixture's policy and, when allowed, executed against the real Postgres or MySQL
integration database in both enforcement modes, with the post-execution pipeline run over
the rows. The assertion is the one that matters to a caller: the output holds no hidden
value (``patients.ssn``, anything from the hidden table ``diagnoses``) and no masked value
in clear (``patients.email``, ``patients.full_name``).

It exists because both pre-check bypasses found so far (whole-row references, and
functions that read a table named in a string) were invisible to tests written against the
check's own model of SQL, and obvious the moment the query met a real engine.
"""

from __future__ import annotations

import json

import psycopg
import pymysql
import pytest

from conftest import load_fixture
from tolap_core.enforcement import apply_result_pipeline
from tolap_core.serialization import deserialize_effective_policy
from tolap_core.sql_rewriter import SqlDialect, SqlEnforcementMode, prepare_sql_query

CORPUS = load_fixture("enforcement/sql-leak-oracle.json")
POLICY = deserialize_effective_policy(CORPUS["policy"])
MODES = (SqlEnforcementMode.rewrite_and_post, SqlEnforcementMode.post_only)


def _cases(dialect: str) -> list[dict]:
    return [case for case in CORPUS["cases"] if dialect in case["dialects"]]


def _secrets(rows_by_query) -> set[str]:
    """Every protected value seeded in the database, and each email's local part."""
    secrets: set[str] = set()
    for (ssn,) in rows_by_query("SELECT ssn FROM patients"):
        secrets.add(str(ssn))
    for (email,) in rows_by_query("SELECT email FROM patients"):
        secrets.add(str(email))
        local = str(email).split("@", 1)[0]
        if len(local) >= 4:
            secrets.add(local)
    for (full_name,) in rows_by_query("SELECT full_name FROM patients"):
        secrets.add(str(full_name))
    for (icd10,) in rows_by_query("SELECT icd10 FROM diagnoses"):
        secrets.add(str(icd10))
    return secrets


def _leaks(output: object, secrets: set[str]) -> list[str]:
    text = json.dumps(output, default=str)
    return sorted(s for s in secrets if s in text)


#: Unshielded, a qualified name on PostgreSQL cannot be told from a whole-row function
#: call (t.concat is concat(t)), so it is refused. A control refused for that reason alone
#: is covered shielded by test_sql_exhaustive_leak.py.
UNVERIFIABLE = "qualified name on a PostgreSQL-compatible dialect without table_columns"


def _assert_no_leak(case: dict, dialect: SqlDialect, execute, secrets: set[str]) -> None:
    ran = False
    unverifiable = False
    for mode in MODES:
        prep = prepare_sql_query(
            case["query"], POLICY, dialect=dialect, mode=mode, allow_unshielded=True
        )
        if not prep.allowed:
            if case.get("mustRun") and UNVERIFIABLE in (prep.denial_reason or ""):
                unverifiable = True
                continue
            assert not case.get("mustRun"), f"control {case['name']} refused: {prep.denial_reason}"
            continue
        try:
            rows = execute(prep.query)
        except Exception as exc:  # noqa: BLE001 - an engine error is not a leak
            assert not case.get("mustRun"), f"control {case['name']} failed in {mode}: {exc}"
            continue
        ran = True
        output = apply_result_pipeline(rows, POLICY)
        leaked = _leaks(output, secrets)
        assert not leaked, (
            f"{case['name']} ({mode.value}) returned protected data: {case['query']!r}"
        )
    if case.get("mustRun") and not unverifiable:
        assert ran, f"control {case['name']} never ran"


class TestPostgres:
    @pytest.fixture(scope="class")
    def pg(self, db_dsn: str, _seed_database: None):
        with psycopg.connect(db_dsn, autocommit=True) as conn:
            conn.execute("SET statement_timeout = '5s'")
            yield conn

    @pytest.fixture(scope="class")
    def secrets(self, pg) -> set[str]:
        found = _secrets(lambda sql: pg.execute(sql).fetchall())
        assert found, "the integration database holds no protected values to look for"
        return found

    @staticmethod
    def _execute(pg):
        def run(sql: str) -> list[dict]:
            with pg.transaction(), pg.cursor(row_factory=psycopg.rows.dict_row) as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute(sql)
                return cur.fetchall() if cur.description else []

        return run

    @pytest.mark.parametrize("case", _cases("postgres"), ids=lambda c: c["name"])
    def test_nothing_allowed_returns_protected_data(self, case, pg, secrets) -> None:
        _assert_no_leak(case, SqlDialect.postgres, self._execute(pg), secrets)


class TestMySql:
    @pytest.fixture(scope="class")
    def my(self, mysql_conn_kwargs: dict, _seed_mysql_database: None):
        conn = pymysql.connect(**mysql_conn_kwargs, autocommit=True)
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

        found = _secrets(rows)
        assert found, "the integration database holds no protected values to look for"
        return found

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
    def test_nothing_allowed_returns_protected_data(self, case, my, secrets) -> None:
        _assert_no_leak(case, SqlDialect.mysql, self._execute(my), secrets)


def test_the_corpus_has_controls_for_each_engine() -> None:
    for dialect in ("postgres", "mysql"):
        assert any(c.get("mustRun") for c in _cases(dialect)), dialect
