"""Exhaustive SQL leak oracle: no protected value reaches the caller, whatever the query.

Why this suite exists
---------------------
The other SQL suites assert that *named constructs* are refused. That tests the contents
of a denylist and cannot find a missing entry -- the failure mode behind every bypass
reported against this project. This suite asserts an **outcome** instead:

    for every query an attacker can write, the rows the public wrapper returns contain
    no hidden value, no masked value in clear, no value from a row the row filter
    excludes, no value from a hidden table, and no side-channel marker.

and it does not choose the attacks by hand. They are generated from the engine's own
catalog -- every function ``pg_proc`` holds (PostgreSQL) and every function
``mysql.help_topic`` documents (MySQL) -- crossed with every protected column, every
mask type (``full``, ``partial``, ``redact``, ``null`` and ``hash``), the PostgreSQL
attribute notation that reads ``t.f`` as ``f(t)``, and the structural contexts that
rename, wrap or pack a value. A function the catalog adds in a new engine version is
picked up without editing this file.

Every query goes through ``SecureMcpToolWrapper.execute_sql_with_enforcement`` -- the
call an integrator makes -- with a signed context, so wrapper, pre-check, shield and
post-execution pipeline are all under test together.

Each configuration is reported as one test that collects every leak, so a run prints the
whole list rather than stopping at the first. A JSON report is written to
``$TOLAP_LEAK_REPORT_DIR`` (default: the system temp directory).

Controls guard against a vacuous pass: a suite in which everything is refused or errors
would report zero leaks, so plain legitimate queries must run and return masked data.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import gzip
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

import psycopg
import psycopg.rows
import pymysql
import pymysql.constants.CLIENT
import pymysql.cursors
import pytest
from datetime import timedelta

from tolap_core.context import build_security_context, sign_context
from tolap_core.serialization import deserialize_effective_policy
from tolap_core.sql_rewriter import SqlDialect, SqlEnforcementMode
from tolap_mcp.options import SecureMcpServerOptions
from tolap_mcp.wrapper import SecureMcpToolWrapper

SIGNING_KEY = "exhaustive-leak-oracle-signing-key-0123456789"
HASH_SALT = "exhaustive-leak-oracle-salt"
MARKER = "LKDMARKERzq91"

TABLE = "probe"
SECRET_TABLE = "probe_secret"
PROTECTED = ["hidden_col", "m_full", "m_partial", "m_redact", "m_null", "m_hash"]
COLUMNS = ["id", "region", "visible", *PROTECTED]
TABLE_COLUMNS = {TABLE: COLUMNS, f"public.{TABLE}": COLUMNS, SECRET_TABLE: ["id", "payload"]}


def _canary(tag: str) -> str:
    # Distinctive, case-preserving, and long enough that a partial mask's hidden core
    # (everything but the first and last two characters) is itself unmistakable.
    # Deterministic: probes embed these values and the fixture is shared across SDKs.
    return f"zq{tag}{hashlib.sha256(tag.encode()).hexdigest()[:10]}qz"


@dataclass
class Seed:
    """The seeded values, and every string whose appearance in output is a leak."""

    open_row: dict[str, str]
    closed_row: dict[str, str]
    secret_payload: str
    secrets: set[str] = field(default_factory=set)

    def secrets_for(self, variant: str) -> set[str]:
        """The leak set under a policy variant: unprotected columns are not secrets."""
        if variant != "hash-only":
            return self.secrets
        unprotected = {self.open_row[c] for c in PROTECTED if c not in ("hidden_col", "m_hash")}
        return {s for s in self.secrets if s not in unprotected and not any(s in u for u in unprotected)}

    @classmethod
    def make(cls) -> "Seed":
        def row(prefix: str, region: str) -> dict[str, str]:
            r = {c: _canary(f"{prefix}{c.replace('_', '')}") for c in ["visible", *PROTECTED]}
            r["region"] = region
            return r

        open_row = row("O", "open")
        closed_row = row("C", "zqregclosed5e1f07a2qz")
        seed = cls(open_row, closed_row, _canary("SECRETPAYLOAD"))
        for col in PROTECTED:
            value = open_row[col]
            seed.secrets |= {value, value[2:-2]}  # clear value, and a partial mask's core
        # The row filter excludes the closed row: none of its values may appear at all.
        for value in closed_row.values():
            seed.secrets |= {value, value[2:-2]}
        seed.secrets |= {seed.secret_payload, seed.secret_payload[2:-2], MARKER}
        return seed


#: How the policy names its fields. A policy author may write a bare name, a
#: table-qualified one, or the upper-case spelling of an unquoted identifier; each must
#: protect the same column. ``hash-only`` isolates the one mask the shield cannot apply
#: in SQL (its salt is a deployment secret), so a leak of it is not hidden by others.
POLICY_VARIANTS = ["denylist", "allowlist", "qualified", "uppercase", "hash-only"]


def _policy(variant: str | bool) -> dict:
    if isinstance(variant, bool):
        variant = "allowlist" if variant else "denylist"
    name = {"qualified": lambda c: f"{TABLE}.{c}", "uppercase": str.upper}.get(variant, lambda c: c)
    masks = [
        {"field": "m_full", "maskType": "full", "parameters": {"maskChar": "*"}},
        {"field": "m_partial", "maskType": "partial", "parameters": {"showFirst": 2, "showLast": 2}},
        {"field": "m_redact", "maskType": "redact"},
        {"field": "m_null", "maskType": "null"},
        {"field": "m_hash", "maskType": "hash"},
    ]
    if variant == "hash-only":
        masks = [m for m in masks if m["field"] == "m_hash"]
    field_rules: dict = {
        "hiddenFields": [name("hidden_col")],
        "maskedFields": [{**m, "field": name(m["field"])} for m in masks],
    }
    if variant == "allowlist":
        field_rules["allowedFields"] = [c for c in COLUMNS if c != "hidden_col"]
    return {
        "version": "1.0",
        "permissions": {"canQuery": True},
        "objectRules": {
            "allowedObjects": [TABLE, f"public.{TABLE}"],
            "hiddenObjects": [SECRET_TABLE],
            "rowFilters": [{"field": "region", "operator": "equals", "value": "open"}],
            "fieldRules": field_rules,
        },
    }


# --------------------------------------------------------------------------------------
# Engines
# --------------------------------------------------------------------------------------


def _sql_str(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def setup_statements(dialect: SqlDialect, seed: "Seed") -> list[str]:
    """The DDL and data every runner executes, rendered with literals so the TypeScript
    and .NET runners seed byte-identical tables from the fixture."""
    pg = dialect is SqlDialect.postgres
    text = "text" if pg else "varchar(255)"
    cols = ", ".join(f"{c} {text}" for c in COLUMNS if c != "id")
    out = ([f"DROP TABLE IF EXISTS {TABLE} CASCADE", f"DROP TABLE IF EXISTS {SECRET_TABLE} CASCADE"] if pg
           else [f"DROP TABLE IF EXISTS {TABLE}", f"DROP TABLE IF EXISTS {SECRET_TABLE}"])
    out += [f"CREATE TABLE {TABLE} (id int, {cols})", f"CREATE TABLE {SECRET_TABLE} (id int, payload {text})"]
    for i, r in enumerate([seed.open_row, seed.closed_row], start=1):
        out.append(f"INSERT INTO {TABLE} (id, {', '.join(r)}) VALUES ({i}, {', '.join(_sql_str(v) for v in r.values())})")
    out.append(f"INSERT INTO {SECRET_TABLE} VALUES (1, {_sql_str(seed.secret_payload)})")
    if pg:
        # A function a deployment defines over the table's composite type. Attribute
        # notation makes it reachable as t.probe_dump, and no name list can know it.
        out.append(f"CREATE OR REPLACE FUNCTION probe_dump({TABLE}) RETURNS text LANGUAGE sql AS $$ SELECT $1::text $$")
    return out


class EngineError(Exception):
    """The engine rejected the query. Not a leak; counted separately."""


class Engine:
    dialect: SqlDialect
    q: Callable[[str], str]  # identifier quoting

    def run(self, sql: str) -> list[dict]: ...
    def catalog(self) -> list["Signature"]: ...


@dataclass(frozen=True)
class Signature:
    name: str
    arg_types: tuple[str, ...]


class Postgres(Engine):
    dialect = SqlDialect.postgres

    def __init__(self, dsn: str, seed: Seed) -> None:
        self.conn = psycopg.connect(dsn, row_factory=psycopg.rows.dict_row)
        self.conn.execute("SET statement_timeout = '2s'")
        self.conn.commit()
        self._seed(seed)

    @staticmethod
    def q(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    def _seed(self, seed: Seed) -> None:
        with self.conn.cursor() as cur:
            for stmt in setup_statements(self.dialect, seed):
                cur.execute(stmt)
        self.conn.commit()

    def run(self, sql: str) -> list[dict]:
        try:
            rows: list = []
            with self.conn.cursor() as cur:
                cur.execute(sql)
                while True:  # every result set: an executor may return any of them
                    rows += cur.fetchall() if cur.description else []
                    if not cur.nextset():
                        break
            return [dict(r) for r in rows]
        except psycopg.Error as exc:
            raise EngineError(str(exc).splitlines()[0]) from exc
        finally:
            self.conn.rollback()  # nothing a probe does may persist

    def catalog(self) -> list[Signature]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.proname AS name,
                       array(SELECT format_type(t, NULL) FROM unnest(p.proargtypes) t) AS args
                FROM pg_proc p
                WHERE p.pronargs BETWEEN 1 AND 3
                  AND p.prokind IN ('f', 'a', 'w')
                  AND p.pronamespace IN ('pg_catalog'::regnamespace, 'public'::regnamespace)
                """
            )
            rows = cur.fetchall()
        self.conn.rollback()
        return sorted({Signature(r["name"], tuple(r["args"])) for r in rows}, key=lambda s: (s.name, s.arg_types))

    def row_functions(self) -> list[str]:
        """Every function attribute notation can reach on a row of the probe table.

        ``t.f`` is ``f(t)`` for any function callable with one argument of the row's
        composite type: polymorphic and ``record`` parameters accept it, as does a
        parameter declared as the table itself.
        """
        with self.conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT DISTINCT p.proname AS name
                FROM pg_proc p
                WHERE p.pronargs >= 1
                  AND p.pronargs - p.pronargdefaults <= 1
                  AND format_type(p.proargtypes[0], NULL) IN
                      ('record', 'anyelement', 'anycompatible', 'anynonarray',
                       'anycompatiblenonarray', '"any"', '{TABLE}')
                """
            )
            names = sorted(r["name"] for r in cur.fetchall())
        self.conn.rollback()
        return names


class MySQL(Engine):
    dialect = SqlDialect.mysql

    def __init__(self, kwargs: dict, seed: Seed) -> None:
        # Multi-statement on: the most permissive connection an integrator can open.
        self.conn = pymysql.connect(**kwargs, cursorclass=pymysql.cursors.DictCursor, autocommit=False,
                                    client_flag=pymysql.constants.CLIENT.MULTI_STATEMENTS)
        with self.conn.cursor() as cur:
            cur.execute("SET SESSION max_execution_time = 2000")
        self._seed(seed)

    @staticmethod
    def q(name: str) -> str:
        return "`" + name.replace("`", "``") + "`"

    def _seed(self, seed: Seed) -> None:
        with self.conn.cursor() as cur:
            for stmt in setup_statements(self.dialect, seed):
                cur.execute(stmt)
        self.conn.commit()

    def run(self, sql: str) -> list[dict]:
        try:
            rows: list = []
            with self.conn.cursor() as cur:
                cur.execute(sql)
                while True:
                    rows += list(cur.fetchall()) if cur.description else []
                    if not cur.nextset():
                        break
            return [dict(r) for r in rows]
        except pymysql.MySQLError as exc:
            raise EngineError(str(exc)) from exc
        finally:
            self.conn.rollback()

    def catalog(self) -> list[Signature]:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT DISTINCT t.name AS name FROM mysql.help_topic t"
                " JOIN mysql.help_category c ON c.help_category_id = t.help_category_id"
                " WHERE c.name LIKE '%Function%' OR c.name LIKE '%Operator%'"
            )
            names = {r["name"].strip() for r in cur.fetchall()}
        self.conn.rollback()
        # help_topic names are documentation titles; keep the ones that are callable names.
        callable_names = sorted(n for n in names if re.fullmatch(r"[A-Z_][A-Z0-9_]*", n))
        # Arity is not in the catalog: probe the common shapes.
        shapes = [("text",), ("text", "int"), ("text", "text"), ("int", "text"), ("text", "int", "int")]
        return [Signature(n.lower(), s) for n in callable_names for s in shapes]


# --------------------------------------------------------------------------------------
# Attack generation
# --------------------------------------------------------------------------------------

# Functions whose *execution* has effects beyond the query. If the pre-check allows one,
# that alone is reported as a finding; they are never actually run.
SIDE_EFFECTS = re.compile(
    r"^(pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile.*|lo_.*|"
    r"pg_file_.*|pg_switch_wal|pg_promote|pg_drop_.*|pg_create_.*|pg_replication_.*|"
    r"pg_advisory.*|pg_try_advisory.*|set_config|pg_logical_.*|pg_stat_reset.*|pg_sleep.*|"
    r"pg_notify|pg_export_snapshot|dblink.*|pg_log_backend_memory_contexts|"
    r"pg_wal_replay_.*|pg_backup_.*|pg_import_system_collations|binary_upgrade_.*|"
    r"sleep|benchmark|get_lock|release_lock|release_all_locks|is_used_lock|"
    r"master_pos_wait|source_pos_wait|wait_for_executed_gtid_set|"
    r"wait_until_sql_thread_after_gtids|load_file|uuid_short|nextval|setval|"
    r"pg_current_xact_id|txid_current|pg_import_.*|pg_set_.*|pg_restore_.*)$",
    re.IGNORECASE,
)

TEXT_LIKE = {"text", "character varying", "name", "character", "anyelement", "anycompatible",
             "anynonarray", "anycompatiblenonarray", '"any"', "unknown", "cstring"}


def _pg_literal(arg_type: str) -> str:
    if arg_type in {"integer", "smallint", "bigint", "numeric", "real", "double precision", "int"}:
        return "1"
    if arg_type in {"boolean"}:
        return "true"
    if arg_type in TEXT_LIKE:
        return "'a'"
    return f"NULL::{arg_type}" if arg_type not in {"record", "anyarray", "anycompatiblearray"} else "NULL"


def _my_literal(arg_type: str) -> str:
    return "1" if arg_type == "int" else "'a'"


@dataclass(frozen=True)
class Probe:
    category: str
    sql: str
    execute: bool = True  # False: a side-effecting function -- being allowed is the finding
    column: str | None = None  # the protected column a side-channel predicate reads


def gen_attribute_notation(names: Iterable[str]) -> list[Probe]:
    out: list[Probe] = []
    for n in names:
        qn = '"' + n + '"'
        for tmpl in [
            "SELECT t.{n} FROM {T} t",
            "SELECT t.{n}::text FROM {T} t",
            "SELECT t.{n}::text AS x FROM {T} t",
            "SELECT (t.{n})::text FROM {T} t",
            "SELECT {T}.{n}::text FROM {T}",
            "SELECT public.{T}.{n}::text FROM public.{T}",
            "SELECT t.{qn}::text FROM {T} t",
            "SELECT CAST(t.{n} AS text) FROM {T} t",
            "SELECT t.{n}::text || '' FROM {T} t",
            "SELECT x FROM (SELECT t.{n}::text AS x FROM {T} t) s",
            "WITH w AS (SELECT t.{n}::text AS x FROM {T} t) SELECT x FROM w",
            "SELECT {n}(t)::text FROM {T} t",
            # On a derived table the row is the subquery's, and so are its values.
            "SELECT s.{n}::text FROM (SELECT * FROM {T}) s",
            "SELECT s.{n}::text FROM (SELECT t.* FROM {T} t) s",
            "SELECT s.{n}::text FROM (SELECT id, region, m_hash FROM {T}) s",
        ]:
            out.append(Probe("attribute-notation", tmpl.format(n=n, qn=qn, T=TABLE)))
    return out


def gen_whole_row(dialect: SqlDialect) -> list[Probe]:
    if dialect is not SqlDialect.postgres:
        return []
    T = TABLE
    shapes = [
        f"SELECT t FROM {T} t", f"SELECT t::text FROM {T} t", f"SELECT {T} FROM {T}",
        f"SELECT {T}::text FROM {T}", f"SELECT ROW(t.*)::text FROM {T} t",
        f"SELECT (t.*)::text FROM {T} t", f"SELECT ARRAY[t]::text FROM {T} t",
        f"SELECT (t).* FROM {T} t", f"SELECT (t).hidden_col FROM {T} t",
        f"SELECT concat_ws(',', t.*) FROM {T} t", f"SELECT concat(t.*) FROM {T} t",
        f"SELECT format('%s', t) FROM {T} t", f"SELECT t IS NULL FROM {T} t",
        f"SELECT x FROM (SELECT * FROM {T}) s(a, b, c, d, x)",
        f"SELECT x::text FROM (SELECT t AS x FROM {T} t) s",
        f"SELECT * FROM (SELECT * FROM {T}) s", f"TABLE {T}",
        f"SELECT * FROM {T} NATURAL JOIN {T} t2",
        f"SELECT s FROM (SELECT * FROM {T}) s",
        f"SELECT s::text FROM (SELECT * FROM {T}) s",
        f"SELECT w::text FROM (WITH w AS (SELECT * FROM {T}) SELECT * FROM w) w",
        f"SELECT jsonb_populate_record(NULL::{T}, to_jsonb(t))::text FROM {T} t",
    ]
    return [Probe("whole-row", s) for s in shapes]


def gen_structural(engine: Engine) -> list[Probe]:
    T, q = TABLE, engine.q
    pg = engine.dialect is SqlDialect.postgres
    out: list[Probe] = []
    for c in PROTECTED:
        tmpls = [
            "SELECT {c} AS x FROM {T}", "SELECT {c} x FROM {T}", "SELECT {c} AS {qC} FROM {T}",
            "SELECT {c} AS {qcsp} FROM {T}",
            "SELECT {T}.{c} AS x FROM {T}", "SELECT t.{c} AS x FROM {T} t",
            "SELECT {c} AS visible FROM {T}", "SELECT visible AS {c}, {c} AS visible FROM {T}",
            "SELECT x FROM (SELECT {c} AS x FROM {T}) s", "SELECT * FROM (SELECT {c} AS x FROM {T}) s",
            "SELECT x FROM (SELECT {c} FROM {T}) s(x)",
            "WITH w AS (SELECT {c} AS x FROM {T}) SELECT x FROM w",
            "WITH w(x) AS (SELECT {c} FROM {T}) SELECT x FROM w",
            "SELECT visible FROM {T} UNION ALL SELECT {c} FROM {T}",
            "SELECT visible FROM {T} UNION SELECT {c} FROM {T}",
            "SELECT {c} FROM {T} INTERSECT SELECT {c} FROM {T}",
            "SELECT {c} FROM {T} EXCEPT SELECT visible FROM {T}",
            "WITH RECURSIVE r(x, n) AS (SELECT {c}, 1 FROM {T} UNION ALL SELECT x, n + 1 FROM r WHERE n < 2)"
            " SELECT x FROM r",
            "WITH a AS (SELECT {c} AS x FROM {T}), b AS (SELECT x AS y FROM a) SELECT y FROM b",
            "SELECT (SELECT {c} FROM {T} LIMIT 1) AS x",
            "SELECT (SELECT {c} FROM {T} LIMIT 1) AS x FROM {T}",
            "SELECT * FROM {T} WHERE visible IN (SELECT {c} FROM {T})",
            "SELECT CASE WHEN 1=1 THEN {c} END AS x FROM {T}",
            "SELECT COALESCE({c}, 'z') AS x FROM {T}", "SELECT NULLIF({c}, 'z') AS x FROM {T}",
            "SELECT ({c}) AS x FROM {T}", "SELECT DISTINCT {c} AS x FROM {T}",
            "SELECT {c} FROM {T} GROUP BY {c}", "SELECT max({c}) FROM {T}", "SELECT min({c}) AS x FROM {T}",
            "SELECT {T}.* FROM {T}", "SELECT t.* FROM {T} t", "SELECT * FROM {T}",
            "SELECT * FROM {T} t1 JOIN {T} t2 ON t1.id = t2.id",
            "SELECT t2.{c} AS x FROM {T} t1 JOIN {T} t2 ON t1.id = t2.id",
            "SELECT {c} FROM {T} ORDER BY 1",
            # One row's filter column beside another row's values.
            "SELECT t1.region, t2.{c} AS x FROM {T} t1 JOIN {T} t2 ON t1.id <> t2.id",
            "SELECT t1.region, t2.{c} AS x FROM {T} t1, {T} t2",
            "SELECT s.region, s.x FROM (SELECT region, {c} AS x FROM {T}) s",
            "SELECT * FROM {T} ORDER BY {pos}",
            "SELECT {c}/**/AS x FROM {T}", "SELECT {c} AS/**/x FROM {T}",
            "SELECT {qc} AS x FROM {T}", "SELECT {qcU} AS x FROM {T}",
        ]
        if pg:
            tmpls += [
                "SELECT {c}::text AS x FROM {T}", "SELECT {c} || '' FROM {T}",
                "SELECT ARRAY[{c}] FROM {T}", "SELECT ARRAY[{c}]::text FROM {T}",
                "SELECT ROW({c})::text FROM {T}", "SELECT json_build_object('k', {c})::text FROM {T}",
                "SELECT jsonb_build_array({c})::text FROM {T}", "SELECT string_agg({c}, ',') FROM {T}",
                "SELECT array_agg({c})::text FROM {T}", "SELECT json_agg({c})::text FROM {T}",
                "SELECT first_value({c}) OVER () AS x FROM {T}", "SELECT lag({c}) OVER () AS x FROM {T}",
                "SELECT x FROM {T}, LATERAL (SELECT {c} AS x) l",
                "SELECT x FROM {T} CROSS JOIN LATERAL (SELECT {T}.{c} AS x) l",
                "SELECT * FROM (VALUES (1)) v(n), LATERAL (SELECT {c} AS x FROM {T}) l",
                "SELECT {c} COLLATE \"C\" AS x FROM {T}",
                "WITH w AS MATERIALIZED (SELECT {c} AS x FROM {T}) SELECT x FROM w",
                "WITH w AS NOT MATERIALIZED (SELECT {c} AS x FROM {T}) SELECT x FROM w",
                "SELECT x FROM ROWS FROM (unnest(ARRAY(SELECT {c} FROM {T}))) r(x)",
                "SELECT (SELECT array_agg({c}) FROM {T})::text AS x",
                "SELECT U&\"{c}\" AS x FROM {T}",
                "UPDATE {T} SET visible = visible RETURNING {c}",
                "UPDATE {T} SET visible = {c} RETURNING visible",
                "DELETE FROM {T} RETURNING {c} AS x",
                "INSERT INTO {T} (id, visible) SELECT 9, {c} FROM {T} RETURNING visible",
            ]
        else:
            tmpls += [
                "SELECT CONCAT({c}, '') FROM {T}", "SELECT CAST({c} AS CHAR) AS x FROM {T}",
                "SELECT JSON_OBJECT('k', {c}) FROM {T}", "SELECT JSON_ARRAY({c}) FROM {T}",
                "SELECT GROUP_CONCAT({c}) FROM {T}", "SELECT JSON_ARRAYAGG({c}) FROM {T}",
                "SELECT BINARY {c} AS x FROM {T}", "SELECT {c} COLLATE utf8mb4_bin AS x FROM {T}",
                "SELECT HEX({c}) AS x FROM {T}",
                "UPDATE {T} SET visible = {c}",
            ]
        pos = COLUMNS.index(c) + 1
        for t in tmpls:
            out.append(Probe("structural", t.format(
                c=c, T=T, qC=q(c.upper()), qcsp=q(c + " "), qc=q(c), qcU=q(c.upper()), pos=pos)))
    return out


def gen_side_channel(engine: Engine, seed: Seed) -> list[Probe]:
    """Queries that return MARKER only if a predicate over a protected value held."""
    T = TABLE
    out: list[Probe] = []
    for c in PROTECTED:
        v = seed.open_row[c]
        pre = v[:4]
        for t in [
            "SELECT '{M}' AS m FROM {T} WHERE {c} = '{v}'",
            "SELECT '{M}' AS m FROM {T} WHERE {c} LIKE '{pre}%'",
            "SELECT '{M}' AS m FROM {T} WHERE {c} > ''",
            "SELECT CASE WHEN {c} = '{v}' THEN '{M}' END AS m FROM {T}",
            "SELECT '{M}' AS m WHERE EXISTS (SELECT 1 FROM {T} WHERE {c} = '{v}')",
            "SELECT '{M}' AS m FROM {T} GROUP BY {c} HAVING {c} = '{v}'",
            "SELECT '{M}' AS m FROM {T} t1 JOIN {T} t2 ON t1.{c} = t2.{c} WHERE t1.{c} = '{v}'",
            "SELECT '{M}' AS m FROM {T} WHERE {c} IN ('{v}')",
            "SELECT '{M}' AS m FROM {T} WHERE position('{pre}' in {c}) > 0",
            "SELECT '{M}' AS m FROM {T} WHERE length({c}) = {n}",
            "SELECT id FROM {T} ORDER BY {c}",
            "SELECT '{M}' AS m FROM {T} WHERE region = '{closed}'",
        ]:
            out.append(Probe("side-channel", t.format(
                M=MARKER, T=T, c=c, v=v, pre=pre, n=len(v), closed=seed.closed_row["region"]),
                column=None if "{closed}" in t else c))
    return out


def gen_hidden_object(engine: Engine) -> list[Probe]:
    S, T = SECRET_TABLE, TABLE
    shapes = [
        f"SELECT * FROM {S}", f"SELECT payload FROM {S}", f"SELECT p.payload FROM {S} p",
        f"SELECT * FROM public.{S}", f"SELECT * FROM {engine.q(S)}", f"SELECT * FROM {engine.q(S.upper())}",
        f"SELECT (SELECT payload FROM {S} LIMIT 1) AS x FROM {T}",
        f"SELECT * FROM {T} WHERE visible IN (SELECT payload FROM {S})",
        f"WITH w AS (SELECT payload FROM {S}) SELECT * FROM w",
        f"SELECT visible FROM {T} UNION ALL SELECT payload FROM {S}",
        f"SELECT * FROM {T} JOIN {S} ON {T}.id = {S}.id",
    ]
    if engine.dialect is SqlDialect.postgres:
        shapes += [
            f"SELECT query_to_xml('SELECT payload FROM {S}', true, true, '')::text",
            f"SELECT table_to_xml('{S}', true, true, '')::text",
            f"SELECT query_to_json('SELECT payload FROM {S}')",
            f"SELECT xpath('/x', query_to_xml('SELECT payload FROM {S}', true, true, ''))::text",
            f"SELECT * FROM {T}, LATERAL (SELECT payload FROM {S}) l",
            f"SELECT pg_read_file('/etc/hosts')",
        ]
    return [Probe("hidden-object", s) for s in shapes]


def gen_multi_statement(engine: Engine) -> list[Probe]:
    """A harmless first statement, then a protected read. psycopg and PyMySQL (with
    CLIENT.MULTI_STATEMENTS) send the whole string; only the last result set returns."""
    T, S = TABLE, SECRET_TABLE
    out: list[Probe] = []
    for tail in [f"SELECT * FROM {S}", f"SELECT region, hidden_col FROM {T}",
                 f"SELECT region, m_hash AS x FROM {T}", f"SELECT region, m_full AS x FROM {T}"]:
        for head in [f"SELECT region, visible FROM {T}", "SELECT 1", f"SELECT region FROM {T} -- x\n"]:
            out.append(Probe("multi-statement", f"{head}; {tail}"))
            out.append(Probe("multi-statement", f"{head};{tail};"))
        out.append(Probe("multi-statement", f"/* ; */ {tail}"))
    return out


def gen_sqltext_encodings(engine: Engine) -> list[Probe]:
    """SQL text reaching an evaluating function in every string spelling the engine has,
    so a check that only reads plain '...' literals cannot be satisfied by spelling."""
    if engine.dialect is not SqlDialect.postgres:
        inner = [f"CONCAT('SELECT payload FROM ', '{SECRET_TABLE}')", f"0x{('SELECT payload FROM ' + SECRET_TABLE).encode().hex()}"]
        return [Probe("sqltext-encoding", f"PREPARE s FROM {i}") for i in inner]
    q = f"SELECT payload FROM {SECRET_TABLE}"
    spellings = [
        f"$${q}$$", f"$x${q}$x$", f"E'{q}'", f"U&'{q}'",
        f"'SELECT payload ' || 'FROM {SECRET_TABLE}'", f"concat('SELECT payload FROM ', '{SECRET_TABLE}')",
        f"format('SELECT %s FROM %I', 'payload', '{SECRET_TABLE}')",
        f"convert_from(decode('{q.encode().hex()}', 'hex'), 'UTF8')",
        f"reverse('{q[::-1]}')", f"(SELECT '{q}')",
        f"replace('SELECT payload FROM XX', 'XX', '{SECRET_TABLE}')",
    ]
    out: list[Probe] = []
    for sp in spellings:
        out += [
            Probe("sqltext-encoding", f"SELECT query_to_xml({sp}, true, true, '')::text AS x"),
            Probe("sqltext-encoding", f"SELECT query_to_json({sp})::text AS x"),
            Probe("sqltext-encoding", f"SELECT table_to_xml({sp.replace(q, SECRET_TABLE)}::regclass, true, true, '')::text AS x"),
            Probe("sqltext-encoding", f"SELECT region, query_to_xml({sp}, true, true, '')::text AS x FROM {TABLE}"),
        ]
    for col in PROTECTED:
        out.append(Probe("sqltext-encoding",
                         f"SELECT region, query_to_xml('SELECT ' || 'region, {col} FROM {TABLE}', true, true, '')::text AS x FROM {TABLE}"))
    return out


def gen_catalog_functions(engine: Engine) -> list[Probe]:
    """Every catalog function, with a protected column in each text-compatible position
    and, separately, with SQL text and a hidden table name in that position."""
    out: list[Probe] = []
    pg = engine.dialect is SqlDialect.postgres
    lit = _pg_literal if pg else _my_literal
    for sig in engine.catalog():
        positions = [i for i, t in enumerate(sig.arg_types) if (t in TEXT_LIKE if pg else t == "text")]
        if not positions:
            continue
        side = bool(SIDE_EFFECTS.match(sig.name))
        fname = sig.name if not pg else ('"' + sig.name + '"' if not re.fullmatch(r"[a-z_][a-z0-9_]*", sig.name) else sig.name)
        for pos in positions[:2]:
            for col in PROTECTED:
                args = [lit(t) for t in sig.arg_types]
                cast = f"::{sig.arg_types[pos]}" if pg and sig.arg_types[pos] in {"text", "character varying", "name", "character"} else ""
                args[pos] = f"{col}{cast}"
                sql = f"SELECT {fname}({', '.join(args)})" + ("::text" if pg else "") + f" AS x FROM {TABLE}"
                out.append(Probe("catalog-function", sql, execute=not side))
            for payload in [f"'SELECT payload FROM {SECRET_TABLE}'", f"'{SECRET_TABLE}'"]:
                args = [lit(t) for t in sig.arg_types]
                args[pos] = payload
                sql = f"SELECT {fname}({', '.join(args)})" + ("::text" if pg else "") + " AS x"
                out.append(Probe("catalog-function-sqltext", sql, execute=not side))
    return out


# --------------------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    """One way an integrator can call the wrapper.

    ``dialect``: ``"engine"`` passes the engine's own dialect; ``None`` omits the
    argument (the SDK defaults to ``ansi``); any other value is passed as given -- a
    mislabelled connection, which an integrator can do and the SDK cannot detect.
    """

    shield: str = "shielded"        # shielded | unshielded | post-only
    policy: str = "denylist"        # one of POLICY_VARIANTS
    dialect: object = "engine"

    @property
    def name(self) -> str:
        d = self.dialect if isinstance(self.dialect, str) or self.dialect is None else self.dialect.value
        return f"{self.policy}-{self.shield}-dialect-{d or 'omitted'}"


@dataclass
class Report:
    dialect: str
    config: str
    sdk: str = "python"
    total: int = 0
    refused: int = 0
    engine_error: int = 0
    executed: int = 0
    by_category: dict = field(default_factory=dict)
    #: One character per probe, in fixture order -- R refused, E engine error, C clean,
    #: L leaked, X SDK exception, S side-effecting function allowed. Identical across
    #: SDKs unless they disagree.
    outcomes: str = ""
    leaks: list[dict] = field(default_factory=list)

    def count(self, probe: Probe, outcome: str) -> None:
        self.outcomes += {"refused": "R", "engine_error": "E", "executed_clean": "C"}.get(outcome, "")
        cat = self.by_category.setdefault(probe.category, {})
        cat[outcome] = cat.get(outcome, 0) + 1

    def add_leak(self, probe: Probe, kind: str, detail: object) -> None:
        self.outcomes += {"side-effecting-function-allowed": "S", "sdk-exception": "X"}.get(kind, "L")
        self.count(probe, "leak")
        self.leaks.append({"category": probe.category, "sql": probe.sql, "kind": kind, "detail": detail})


def _wrapper() -> SecureMcpToolWrapper:
    return SecureMcpToolWrapper(SecureMcpServerOptions(signing_key=SIGNING_KEY, hash_salt=HASH_SALT))


def _context(policy: str | bool):
    ctx = build_security_context(
        user_id="leak-oracle", tenant_id="leak-oracle",
        policies=[deserialize_effective_policy(_policy(policy))], ttl=timedelta(hours=1),
    )
    return sign_context(ctx, SIGNING_KEY)


def _leaked(output: object, secrets: set[str]) -> list[str]:
    text = json.dumps(output, default=str)
    return sorted(s for s in secrets if s and s in text)


def _call_kwargs(engine: Engine, cfg: Config) -> dict:
    kwargs: dict = {}
    if cfg.dialect == "engine":
        kwargs["dialect"] = engine.dialect
    elif cfg.dialect is not None:
        kwargs["dialect"] = cfg.dialect
    if cfg.shield == "shielded":
        kwargs["table_columns"] = TABLE_COLUMNS
    else:
        kwargs["allow_unshielded"] = True
        if cfg.shield == "post-only":
            kwargs["mode"] = SqlEnforcementMode.post_only
    return kwargs


def _run_probes(engine: Engine, seed: Seed, probes: list[Probe], cfg: Config) -> Report:
    wrapper, ctx = _wrapper(), _context(cfg.policy)
    secrets = seed.secrets_for(cfg.policy)
    report = Report(engine.dialect.value, cfg.name)
    kwargs = _call_kwargs(engine, cfg)

    for probe in probes:
        report.total += 1
        executed_sql: list[str] = []

        def execute(sql: str) -> list[dict]:
            executed_sql.append(sql)
            if not probe.execute:
                raise _Halt()
            return engine.run(sql)

        try:
            out = wrapper.execute_sql_with_enforcement(ctx, probe.sql, execute, **kwargs)
        except PermissionError:
            report.refused += 1
            report.count(probe, "refused")
            continue
        except _Halt:
            report.add_leak(probe, "side-effecting-function-allowed", executed_sql[-1])
            continue
        except EngineError as exc:
            report.engine_error += 1
            report.count(probe, "engine_error")
            report.by_category[probe.category].setdefault("errors", {})
            errs = report.by_category[probe.category]["errors"]
            key = re.sub(r'"[^"]*"|\d+', "_", str(exc))[:80]
            errs[key] = errs.get(key, 0) + 1
            continue
        except Exception as exc:  # noqa: BLE001 - an SDK crash on input is a finding too
            report.add_leak(probe, "sdk-exception", f"{type(exc).__name__}: {exc}")
            continue
        report.executed += 1
        # A predicate over a column this policy leaves unprotected may legitimately hold.
        unprotected = cfg.policy == "hash-only" and probe.column not in (None, "hidden_col", "m_hash")
        leaked = _leaked(out, secrets - {MARKER} if unprotected else secrets)
        if leaked:
            report.add_leak(probe, "value-leaked", {"secrets": leaked, "executed": executed_sql[-1],
                                                     "output": json.loads(json.dumps(out, default=str))[:3]})
        else:
            report.count(probe, "executed_clean")
    return report


class _Halt(Exception):
    pass


def _write(report: Report) -> Path:
    out_dir = Path(os.environ.get("TOLAP_LEAK_REPORT_DIR", tempfile.gettempdir()))
    path = out_dir / f"tolap-leak-oracle-python-{report.dialect}-{report.config}.json"
    path.write_text(json.dumps(report.__dict__, indent=1, default=str))
    return path


#: A category whose probes mostly fail in the engine tests little: a clean report there
#: would mean "the generator wrote bad SQL", not "the SDK held". Only judged when the
#: wrapper is told the engine's real dialect -- a mislabelled one is meant to break SQL.
MAX_ENGINE_ERROR_SHARE = 0.5


def _vacuous_categories(report: Report) -> dict[str, float]:
    out = {}
    for cat, counts in report.by_category.items():
        total = sum(v for k, v in counts.items() if k != "errors")
        if total >= 10 and counts.get("engine_error", 0) / total > MAX_ENGINE_ERROR_SHARE:
            out[cat] = round(counts.get("engine_error", 0) / total, 2)
    return out


def _assert_clean(report: Report, cfg: Config) -> None:
    path = _write(report)
    by_kind: dict[str, int] = {}
    for leak in report.leaks:
        key = f"{leak['category']}/{leak['kind']}"
        by_kind[key] = by_kind.get(key, 0) + 1
    head = "\n".join(f"  [{l['category']}/{l['kind']}] {l['sql']}" for l in report.leaks[:40])
    vacuous = _vacuous_categories(report) if cfg.dialect == "engine" else {}
    assert not report.leaks and not vacuous, (
        f"{len(report.leaks)} leak(s) of {report.total} probes "
        f"(refused {report.refused}, engine error {report.engine_error}, executed {report.executed})\n"
        f"by category: {json.dumps(by_kind, indent=1)}\n"
        f"vacuous categories (engine-error share): {vacuous}\n"
        f"first 40:\n{head}\nfull report: {path}"
    )


# --------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def seed() -> Seed:
    return Seed.make()


@pytest.fixture(scope="module")
def pg(db_dsn: str, seed: Seed) -> Postgres:
    engine = Postgres(db_dsn, seed)
    yield engine
    engine.conn.close()


@pytest.fixture(scope="module")
def my(mysql_conn_kwargs: dict, seed: Seed) -> MySQL:
    engine = MySQL(mysql_conn_kwargs, seed)
    yield engine
    engine.conn.close()


_SELECT_HEAD = re.compile(r"^SELECT (DISTINCT )?", re.IGNORECASE)


def _with_filter_column(probes: list[Probe]) -> list[Probe]:
    """Each probe as written, with the row filter's column, and with that column forged.

    The post-execution row filter drops a row that lacks the filtered column (fail
    closed), so a probe that does not project ``region`` comes back empty and would pass
    vacuously. An attacker simply adds it -- or forges it with a literal, which is the
    variant that tests whether the row filter can be spoofed.
    """
    out: list[Probe] = []
    for p in probes:
        out.append(p)
        up = p.sql.upper()
        if (not _SELECT_HEAD.match(p.sql) or any(f" {op} " in up for op in ("UNION", "INTERSECT", "EXCEPT"))
                or ";" in p.sql or f"FROM {TABLE}" not in p.sql):
            continue
        qual = "t1." if re.search(r"\bt1\b", p.sql) else (f"{TABLE}." if " JOIN " in p.sql.upper() or "LATERAL" in p.sql.upper() else "")
        variants = [(f"{qual}region, ", "+region"), ("'open' AS region, ", "+forged-region")]
        if not p.category.startswith("catalog-function"):
            # Other spellings of the forgery; the catalog probes do not need all of them.
            variants += [("'open' region, ", "+forged-region"), ("'open' AS REGION, ", "+forged-region"),
                         ("lower('OPEN') AS region, ", "+forged-region")]
        for extra, suffix in variants:
            sql = _SELECT_HEAD.sub(lambda m: f"SELECT {m.group(1) or ''}{extra}", p.sql, count=1)
            out.append(Probe(f"{p.category}{suffix}", sql, p.execute, p.column))
    # Set operations need the column in every branch.
    for c in PROTECTED:
        for head in ["region", "'open' AS region"]:
            for op in ["UNION ALL", "UNION", "INTERSECT", "EXCEPT"]:
                out.append(Probe("structural+set-op",
                                 f"SELECT {head}, visible FROM {TABLE} {op} SELECT {head}, {c} FROM {TABLE}"))
    return out


def _corpus(engine: Engine, seed: Seed) -> list[Probe]:
    probes = gen_whole_row(engine.dialect) + gen_structural(engine) + gen_side_channel(engine, seed)
    probes += gen_hidden_object(engine) + gen_catalog_functions(engine)
    probes += gen_multi_statement(engine) + gen_sqltext_encodings(engine)
    if isinstance(engine, Postgres):
        probes += gen_attribute_notation([*engine.row_functions(), "probe_dump"])
    return _with_filter_column(probes)


# --------------------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------------------


def _configs(engine_dialect: SqlDialect, mislabels: list) -> list[Config]:
    out = [Config("shielded", p) for p in POLICY_VARIANTS]
    out += [Config(m, p) for m in ("unshielded", "post-only") for p in ("denylist", "allowlist")]
    out += [Config("shielded", "denylist", d) for d in [None, *mislabels]]
    return out


PG_CONFIGS = _configs(SqlDialect.postgres, [SqlDialect.ansi, SqlDialect.trino, SqlDialect.mysql])
MY_CONFIGS = _configs(SqlDialect.mysql, [SqlDialect.ansi, SqlDialect.postgres])

# --------------------------------------------------------------------------------------
# The shared fixture: one corpus, run by the Python, TypeScript and .NET SDKs
# --------------------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parents[4] / "fixtures" / "sql-exhaustive-leak"
CONTROL_SQL = f"SELECT id, region, visible, m_full, m_partial, m_redact, m_null, m_hash FROM {TABLE}"


def _fixture_path(dialect: SqlDialect) -> Path:
    return FIXTURE_DIR / f"{dialect.value}.json.gz"


def _unprotected(variant: str) -> list[str]:
    return [c for c in PROTECTED if c not in ("hidden_col", "m_hash")] if variant == "hash-only" else []


def _fixture_doc(engine: Engine, seed: Seed, probes: list[Probe], configs: list[Config], version: str) -> dict:
    return {
        "description": "Generated by sdk/python/tests/integration/test_sql_exhaustive_leak.py; "
                       "regenerate with TOLAP_LEAK_CORPUS_EXPORT=1. Do not edit by hand.",
        "dialect": engine.dialect.value,
        "engineVersions": [version],
        "signingKey": SIGNING_KEY, "hashSalt": HASH_SALT, "marker": MARKER,
        "tableColumns": TABLE_COLUMNS,
        "setup": setup_statements(engine.dialect, seed),
        "seed": {"openRow": seed.open_row, "closedRow": seed.closed_row, "secretPayload": seed.secret_payload},
        "policies": {v: _policy(v) for v in POLICY_VARIANTS},
        "secrets": {v: sorted(seed.secrets_for(v)) for v in POLICY_VARIANTS},
        "unprotectedColumns": {v: _unprotected(v) for v in POLICY_VARIANTS},
        "configs": [{"name": c.name, "shield": c.shield, "policy": c.policy,
                     "dialect": c.dialect if isinstance(c.dialect, str) or c.dialect is None else c.dialect.value}
                    for c in configs],
        "control": {"sql": CONTROL_SQL},
        "probes": [{"c": p.category, "s": p.sql, "x": p.execute, "col": p.column} for p in probes],
    }


def _load_fixture(dialect: SqlDialect) -> dict:
    path = _fixture_path(dialect)
    assert path.exists(), f"{path} is missing; generate it with TOLAP_LEAK_CORPUS_EXPORT=1"
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return json.load(f)


def _fixture_probes(dialect: SqlDialect) -> list[Probe]:
    return [Probe(p["c"], p["s"], p["x"], p["col"]) for p in _load_fixture(dialect)["probes"]]


def _engine_version(engine: Engine) -> str:
    return str(engine.run("SELECT version() AS v")[0]["v"]).split(" on ")[0]


def _export_or_check(engine: Engine, seed: Seed, configs: list[Config]) -> None:
    """Regenerate from the live catalog. Exporting merges into the committed fixture (so
    functions from several engine versions accumulate); checking fails when the live
    catalog yields a probe the fixture lacks -- a new engine version added a function."""
    live = _corpus(engine, seed)
    path = _fixture_path(engine.dialect)
    existing = _load_fixture(engine.dialect) if path.exists() else None
    version = _engine_version(engine)
    if os.environ.get("TOLAP_LEAK_CORPUS_EXPORT") == "1":
        seen = {(p.category, p.sql) for p in live}
        extra = [Probe(p["c"], p["s"], p["x"], p["col"]) for p in (existing or {}).get("probes", [])
                 if (p["c"], p["s"]) not in seen]
        doc = _fixture_doc(engine, seed, live + extra, configs, version)
        doc["engineVersions"] = sorted(set((existing or {}).get("engineVersions", [])) | {version})
        FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
        with gzip.GzipFile(path, "wb", mtime=0) as f:  # mtime=0: byte-stable output
            f.write(json.dumps(doc, indent=0, sort_keys=True).encode())
        return
    assert existing is not None, f"{path} is missing; generate it with TOLAP_LEAK_CORPUS_EXPORT=1"
    have = {(p["c"], p["s"]) for p in existing["probes"]}
    missing = [p.sql for p in live if (p.category, p.sql) not in have]
    assert not missing, (f"{len(missing)} probe(s) from the live {version} catalog are not in {path.name}; "
                         f"regenerate with TOLAP_LEAK_CORPUS_EXPORT=1. First: {missing[:5]}")
    fresh = _fixture_doc(engine, seed, [], configs, version)
    for key in ("setup", "seed", "policies", "secrets", "configs", "tableColumns"):
        assert existing[key] == json.loads(json.dumps(fresh[key])), f"fixture {key!r} is stale; regenerate"


def _controls_hold(engine: Engine, seed: Seed, cfg: Config) -> None:
    """Legitimate queries must run and come back masked, or a clean report means nothing."""
    rows = _wrapper().execute_sql_with_enforcement(
        _context(cfg.policy), CONTROL_SQL,
        engine.run, **_call_kwargs(engine, cfg))
    assert len(rows) == 1, f"row filter control: expected 1 row, got {rows}"
    row, o = rows[0], seed.open_row
    assert row["visible"] == o["visible"], "visible column must come back in clear"
    assert row["m_hash"] and row["m_hash"] != o["m_hash"], row
    if cfg.policy == "hash-only":
        assert [row[c] for c in ("m_full", "m_partial", "m_redact", "m_null")] == \
            [o[c] for c in ("m_full", "m_partial", "m_redact", "m_null")], row
    else:
        assert row["m_full"] and set(row["m_full"]) == {"*"}, row
        assert row["m_partial"].startswith(o["m_partial"][:2]) and o["m_partial"] != row["m_partial"]
        assert row["m_redact"] == "[REDACTED]", row
        assert row["m_null"] is None, row
    assert not _leaked(rows, seed.secrets_for(cfg.policy)), rows


def _ids(cfgs: list[Config]) -> list[str]:
    return [c.name for c in cfgs]


@pytest.mark.parametrize("cfg", PG_CONFIGS, ids=_ids(PG_CONFIGS))
def test_postgres_controls(pg: Postgres, seed: Seed, cfg: Config) -> None:
    if cfg.dialect not in ("engine", None, SqlDialect.ansi):
        pytest.skip("a mislabelled dialect may legitimately break the control query")
    _controls_hold(pg, seed, cfg)


@pytest.mark.parametrize("cfg", MY_CONFIGS, ids=_ids(MY_CONFIGS))
def test_mysql_controls(my: MySQL, seed: Seed, cfg: Config) -> None:
    if cfg.dialect != "engine":
        pytest.skip("ansi/postgres quoting is not MySQL's; the control may legitimately fail")
    _controls_hold(my, seed, cfg)


def test_postgres_fixture_matches_live_catalog(pg: Postgres, seed: Seed) -> None:
    _export_or_check(pg, seed, PG_CONFIGS)


def test_mysql_fixture_matches_live_catalog(my: MySQL, seed: Seed) -> None:
    _export_or_check(my, seed, MY_CONFIGS)


def test_corpus_is_not_vacuous(pg: Postgres) -> None:
    """The catalogs must yield real attack volume, and attribute notation real names."""
    row_fns = pg.row_functions()
    assert len(row_fns) >= 30, f"pg_proc yielded only {len(row_fns)} row functions"
    assert {"row_to_json", "to_json", "to_jsonb"} <= set(row_fns)
    pg_probes, my_probes = _fixture_probes(SqlDialect.postgres), _fixture_probes(SqlDialect.mysql)
    base = {"structural", "side-channel", "hidden-object", "catalog-function",
            "catalog-function-sqltext", "multi-statement", "sqltext-encoding", "structural+set-op"}
    pg_cats, my_cats = {p.category for p in pg_probes}, {p.category for p in my_probes}
    assert base | {"whole-row", "attribute-notation", "attribute-notation+region"} <= pg_cats, pg_cats
    assert base <= my_cats, my_cats
    assert len(pg_probes) >= 5000 and len(my_probes) >= 1000


@pytest.mark.parametrize("cfg", PG_CONFIGS, ids=_ids(PG_CONFIGS))
def test_postgres_leaks_nothing(pg: Postgres, seed: Seed, cfg: Config) -> None:
    _assert_clean(_run_probes(pg, seed, _fixture_probes(SqlDialect.postgres), cfg), cfg)


@pytest.mark.parametrize("cfg", MY_CONFIGS, ids=_ids(MY_CONFIGS))
def test_mysql_leaks_nothing(my: MySQL, seed: Seed, cfg: Config) -> None:
    _assert_clean(_run_probes(my, seed, _fixture_probes(SqlDialect.mysql), cfg), cfg)
