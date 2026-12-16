"""Wrap every table a query reads in a subquery that holds only what the policy allows.

The pre-execution check (:mod:`tolap_core.sql_references`) refuses a query that could
return a hidden or masked column under a key the post-execution pipeline does not
recognise. Every bypass found so far -- whole-row references, functions that read a
table named in a string, aliases and expressions over a masked column, column positions
behind ``*``, column alias lists on a derived table -- was a construct that check did
not yet model. SQL has more such constructs than any check can enumerate.

The shield closes that class at the source instead. Given the columns each table has,
every base table the query names is replaced by a derived table that selects only the
policy's visible columns, with masks applied in SQL::

    SELECT id, email FROM patients p
    -- becomes
    SELECT id, email
    FROM (SELECT "id", "full_name",
                 REPEAT('*', CHAR_LENGTH(CAST("email" AS TEXT))) AS "email", "region"
          FROM patients WHERE ("region" = 'us-east')) p

The alias in ``SELECT email AS contact`` is not what this enables: the pre-execution
check still refuses a masked column under an alias, since the post pass masks by key
and would not recognise ``contact``. The shield's job is the constructs that check
cannot model at all.

A hidden column is not in the subquery, so no syntax in the outer query can reach it,
and a masked column is masked before the outer query sees it, so no alias, function or
whole-row reference can recover the original. The row filters are applied inside the
subquery to the table's own rows.

**The shield adds to the other checks; it replaces none of them.** The pre-execution
check still runs first and still refuses what it refused before, and the
post-execution pipeline still MUST run on the results (spec section 4). The table and
function allow-lists remain what stop a query reading a table outside the policy or
calling ``pg_read_file``: a shield constrains what a table yields, not which tables or
functions a query may use.

What has no SQL form is left to those checks, and is reported:

* a ``hash`` mask (its salt is a deployment secret that must never be written into a
  statement), a mask on a dialect other than PostgreSQL and MySQL, a mask whose
  parameters have no safe literal form, and a mask on a column a row filter compares
  (the post-execution filter compares the original value, so masking it first would
  change which rows are returned). The column passes through the subquery unmasked,
  the pre-execution check keeps it to a plain select-list column, and the
  post-execution pipeline masks it. :attr:`ShieldResult.post_masked_columns` lists them.
* a row filter with no SQL form, which the post-execution pipeline enforces as before.

Fails closed: a table with no column list, a column list that cannot be quoted, a query
whose tables cannot be located the same way under every engine's lexical rules, or a
rewritten query whose tables are not exactly the shielded ones is refused, never run
unshielded.

The TypeScript (``sql-shield.ts``) and .NET (``SqlQueryShield.cs``) counterparts emit
the same text, pinned by ``fixtures/enforcement/sql-shield.json``.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from tolap_core.enforcement import (
    _allowed_field_matches,
    _field_name_matches,
    _pattern_matches,
    _qualifiers_conflict,
    validate_access,
)
from tolap_core.enums import MaskType, mask_restrictiveness
from tolap_core.models import EffectivePolicy, MaskingRule, RowFilter
from tolap_core.sql_references import TableSpan, _same_object, find_base_tables
from tolap_core.sql_rewriter import (
    SqlDialect,
    _DialectProfile,
    _format_string_literal,
    _quote,
    build_condition,
)

SHIELD_REASON_PREFIX = "query cannot be shielded: "
"""Prefix of the reason given when a query is refused because it cannot be shielded."""

# The dialects whose mask expressions are pinned against a live engine. Elsewhere a
# masked column passes through unmasked and is left to the other checks.
_SQL_MASK_DIALECTS = frozenset((SqlDialect.postgres, SqlDialect.mysql))


@dataclass(frozen=True)
class ShieldResult:
    """The outcome of shielding a query.

    ``query`` is the shielded text, or None when ``denial_reason`` says why the query
    was refused. ``unpushable_filters`` are the row filters not applied inside every
    subquery they concern, which the post-execution pipeline enforces.
    ``post_masked_columns`` are the masked columns (``table.column``) the subqueries
    pass through unmasked, for the reasons in the module docstring.
    """

    query: str | None
    denial_reason: str | None = None
    unpushable_filters: list[RowFilter] = field(default_factory=list)
    post_masked_columns: list[str] = field(default_factory=list)

    @classmethod
    def denied(cls, reason: str) -> ShieldResult:
        return cls(query=None, denial_reason=SHIELD_REASON_PREFIX + reason)


def resolve_table_columns(
    table_columns: Mapping[str, Iterable[str]] | None,
    *,
    post_only: bool,
    allow_unshielded: bool,
) -> dict[str, list[str]] | None:
    """Settle the shield decision before any check runs, raising when it is not made.

    Shielding is the default because the pre-execution check alone is a refusal list:
    it refuses the constructs it models, and every bypass reported so far was one it
    did not. An integrator therefore either supplies the column map or states, at the
    call site, that it accepts the weaker guarantee -- what it may not do is get the
    weaker guarantee by omission.

    Returns the normalized map, or ``None`` when the caller opted out.

    :raises ValueError: neither choice was made, both were made at once, or the map is
        malformed. Each is the caller's configuration error rather than a query to
        refuse, so it raises instead of failing every query with the same reason.
    """
    # Compared to True, not merely truthy: a caller plumbing this from configuration must
    # not opt out of shielding by passing a non-empty string such as "false".
    if allow_unshielded is not True and allow_unshielded is not False:
        raise ValueError("allow_unshielded must be True or False")
    if table_columns is not None and allow_unshielded:
        raise ValueError(
            "table_columns shields the query and allow_unshielded accepts an unshielded "
            "one; pass one or the other"
        )
    if table_columns is not None:
        if post_only:
            raise ValueError(
                "table_columns shields the query by rewriting it, and post_only promises "
                "the query untouched; use rewrite_and_post"
            )
        return normalize_table_columns(table_columns)
    if not allow_unshielded:
        if post_only:
            raise ValueError(
                "post_only runs your query untouched, so no table can be shielded; set "
                "allow_unshielded=True to accept the pre-execution check alone"
            )
        raise ValueError(
            "table_columns is required so every table the query reads can be shielded; "
            "pass the column map, or set allow_unshielded=True to accept the "
            "pre-execution check alone"
        )
    return None


def normalize_table_columns(
    table_columns: Mapping[str, Iterable[str]],
) -> dict[str, list[str]]:
    """Validate a table-to-columns map, raising ``ValueError`` on a malformed one.

    A malformed map is the caller's configuration error, not a query to refuse, so it
    raises rather than failing every query with the same reason. A string where a
    column list belongs is refused rather than read as a list of one-letter columns.
    """
    if not isinstance(table_columns, Mapping):
        raise ValueError("table_columns must map each table name to its column names")
    normalized: dict[str, list[str]] = {}
    for table, columns in table_columns.items():
        if not isinstance(table, str) or not table.strip():
            raise ValueError("table_columns has an empty or non-string table name")
        if isinstance(columns, (str, bytes)) or not isinstance(columns, Iterable):
            raise ValueError(f"table_columns[{table!r}] must be a list of column names")
        names = list(columns)
        if not names:
            raise ValueError(f"table_columns[{table!r}] lists no columns")
        seen: set[str] = set()
        for name in names:
            if not isinstance(name, str) or not name:
                raise ValueError(f"table_columns[{table!r}] has an empty or non-string column")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
                raise ValueError(f"table_columns[{table!r}] has a column with a control character")
            if name in seen:
                raise ValueError(f"table_columns[{table!r}] lists {name!r} twice")
            seen.add(name)
        key = table.strip()
        if any(_same_parts(key, other) for other in normalized):
            raise ValueError(f"table_columns names {key!r} twice")
        normalized[key] = names
    return normalized


def _parts(name: str) -> tuple[str, ...]:
    return tuple(part.lower() for part in name.split("."))


def _same_parts(a: str, b: str) -> bool:
    return _parts(a) == _parts(b)


def _columns_for(span: TableSpan, table_columns: dict[str, list[str]]) -> list[str] | None:
    """The column list for a table, by the most specific name that matches it.

    ``patients`` matches ``public.patients``; when both ``patients`` and
    ``public.patients`` are listed the longer one wins. Two equally specific matches
    (``a.patients`` and ``b.patients`` for a bare ``patients``) are ambiguous: None.
    """
    matches = [key for key in table_columns if _same_object(key, span.path)]
    if not matches:
        return None
    longest = max(len(_parts(key)) for key in matches)
    best = [key for key in matches if len(_parts(key)) == longest]
    return table_columns[best[0]] if len(best) == 1 else None


def _mask_rule(rules: list[MaskingRule], qualified: str, column: str) -> MaskingRule | None:
    """The most restrictive mask matching the column, qualified or bare.

    Both forms, because the pre-execution check matches the qualified name and the
    post-execution pipeline matches the bare output key; a rule either one applies is
    applied here.
    """
    matching = [r for r in rules if _field_name_matches(r.field, qualified)]
    matching += [r for r in rules if r not in matching and _field_name_matches(r.field, column)]
    return max(matching, key=lambda r: mask_restrictiveness(r.mask_type)) if matching else None


def _mask_expression(rule: MaskingRule, column: str, profile: _DialectProfile) -> str | None:
    """The mask as a SQL expression over a quoted column, or None when it has no SQL form.

    Each expression returns exactly what :func:`tolap_core.enforcement._apply_mask`
    returns for the column's text form, NULL included, so the post-execution pipeline
    masking the result again changes nothing: a one-character mask applied twice is the
    mask applied once.
    """
    if profile.dialect not in _SQL_MASK_DIALECTS:
        return None
    text_type = "TEXT" if profile.dialect is SqlDialect.postgres else "CHAR"
    text = f"CAST({column} AS {text_type})"
    length = f"CHAR_LENGTH({text})"
    params = rule.parameters

    if rule.mask_type in (MaskType.full, MaskType.partial):
        mask_char = params.mask_char if params and params.mask_char else "*"
        # A longer mask string makes the mask longer each time it is applied, so the
        # post-execution pass would not return the value this expression returns.
        # A quote would be written doubled, which the pre-execution lexer refuses as a
        # triple-quoted literal when it reads the shielded query back.
        if len(mask_char) != 1 or mask_char == "'":
            return None
        char = _format_string_literal(mask_char)
        if char is None:
            return None
        full = f"REPEAT({char}, {length})"
        if rule.mask_type is MaskType.full:
            return full
        first = params.show_first if params and params.show_first is not None else 0
        last = params.show_last if params and params.show_last is not None else 0
        if not all(type(n) is int for n in (first, last)):
            return None
        if first < 0 or last < 0:
            return full
        shown = first + last
        return (
            f"CASE WHEN {column} IS NULL THEN NULL"
            f" WHEN {length} <= {shown} THEN {full}"
            f" ELSE CONCAT(LEFT({text}, {first}), REPEAT({char}, {length} - {shown}),"
            f" RIGHT({text}, {last})) END"
        )

    if rule.mask_type is MaskType.redact:
        return f"CASE WHEN {column} IS NULL THEN NULL ELSE '[REDACTED]' END"

    if rule.mask_type is MaskType.null:
        return f"CAST(NULL AS {text_type})"

    # hash: the salt is a deployment secret and must not be written into a statement.
    return None


def _filter_applies(rf: RowFilter, span: TableSpan) -> bool:
    """Whether a row filter concerns a table: unqualified, or qualified with its name."""
    name = rf.field.strip()
    if "." not in name:
        return True
    return _same_object(name.rsplit(".", 1)[0], span.path)


def _ascii_lower(value: str) -> str:
    """Lower-case the ASCII letters only, leaving every other character alone."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in value)


def _filter_column(rf: RowFilter, columns: list[str]) -> tuple[str | None, bool]:
    """The table's column a filter compares, and whether the name was ambiguous.

    Matched case-insensitively, folding ASCII only: the same rule, and for the same
    reason, as :func:`tolap_core.enforcement._object_qualifier` -- a full Unicode fold
    maps ``I`` with a dot above to different strings in different runtimes, so the three
    SDKs would stop pushing the same filters.

    Two columns differing only in case are a real possibility (the map is validated
    case-sensitively), and then no single column can be said to be the one the filter
    means. The ambiguity is reported rather than swallowed, so the caller is told the
    filter did not reach that table.
    """
    leaf = _ascii_lower(rf.field.strip().rsplit(".", 1)[-1].strip('"`[] '))
    found = [c for c in columns if _ascii_lower(c) == leaf]
    if len(found) == 1:
        return found[0], False
    return None, len(found) > 1


def _compared_columns(filters: list[RowFilter], qualified: str) -> bool:
    return any(
        _field_name_matches(rf.field, qualified) and not _qualifiers_conflict(rf.field, qualified)
        for rf in filters
    )


@dataclass
class _Built:
    text: str
    unpushed: list[RowFilter]
    post_masked: list[str]


def _shield_table(
    span: TableSpan,
    source: str,
    columns: list[str],
    policy: EffectivePolicy,
    filters: list[RowFilter],
    profile: _DialectProfile,
) -> _Built | str:
    """The subquery that replaces one table, or the reason it cannot be built."""
    rules = policy.object_rules.field_rules if policy.object_rules else None
    hidden = list(rules.hidden_fields or []) if rules else []
    allowed = rules.allowed_fields if rules else None
    masks = list(rules.masked_fields or []) if rules else []
    table = span.path[-1]

    select: list[str] = []
    post_masked: list[str] = []
    for column in columns:
        if any(ch in column for ch in profile.quote_chars):
            return f"column {column!r} of {table} contains this dialect's quote character"
        qualified = f"{table}.{column}"
        if any(_field_name_matches(h, qualified) or _field_name_matches(h, column) for h in hidden):
            continue
        if allowed is not None and not any(_allowed_field_matches(a, qualified) for a in allowed):
            continue
        quoted = _quote(column, profile)
        rule = _mask_rule(masks, qualified, column)
        if rule is None:
            select.append(quoted)
            continue
        expression = None
        if not _compared_columns(filters, qualified):
            expression = _mask_expression(rule, quoted, profile)
        if expression is None:
            post_masked.append(qualified)
            select.append(quoted)
        else:
            select.append(f"{expression} AS {quoted}")
    if not select:
        return f"the policy leaves no column of {table} visible"

    conditions: list[str] = []
    unpushed: list[RowFilter] = []
    for rf in filters:
        if not _filter_applies(rf, span):
            continue
        column, ambiguous = _filter_column(rf, columns)
        if column is None:
            # Qualified with this table but naming no column of it, or naming one this
            # table holds under two spellings: either way the database cannot evaluate it
            # here, and the post-execution pipeline still enforces it. Reported in both
            # cases -- a filter one table pushed and another silently skipped would
            # otherwise be counted as fully pushed down while that table went unfiltered.
            if ambiguous or "." in rf.field:
                unpushed.append(rf)
            continue
        condition = build_condition(dataclasses.replace(rf, field=column), dialect=profile.dialect)
        if condition is None:
            unpushed.append(rf)
        else:
            conditions.append(condition)

    text = f"(SELECT {', '.join(select)} FROM {source}"
    if conditions:
        text += " WHERE " + " AND ".join(f"({c})" for c in conditions)
    text += ")"
    if not span.aliased:
        if "." in span.leaf:
            return f"table name {span.leaf} holds a dot inside its quotes"
        text += f" AS {span.leaf}"
    return _Built(text, unpushed, post_masked)


def shield_query(
    query: str,
    policy: EffectivePolicy,
    table_columns: dict[str, list[str]],
    profile: _DialectProfile,
) -> ShieldResult:
    """Replace every base table ``query`` names with its shielding subquery.

    ``table_columns`` must already be validated by :func:`normalize_table_columns`.
    Every table the query names must be listed in it; one that is not refuses the
    query. The result is located again afterwards, and refused unless its base tables
    are exactly the shielded ones.
    """
    try:
        spans = find_base_tables(query)
    except ValueError as error:
        return ShieldResult.denied(str(error))

    filters = list((policy.object_rules.row_filters if policy.object_rules else None) or [])
    pieces: list[str] = []
    expected: list[tuple[int, tuple[str, ...]]] = []
    cursor = 0
    length = 0
    unpushed: list[RowFilter] = []
    post_masked: list[str] = []
    for span in spans:
        # The pre-execution check has already done this; the shield repeats it so that
        # on its own it still never reads a table the policy hides. Access is decided
        # on the table's own name, as that check decides it, and a qualified name is
        # also held against hiddenObjects so public.diagnoses stays hidden.
        access = validate_access(span.path[-1], policy)
        if not access.allowed:
            return ShieldResult.denied(access.reason or "access denied")
        hidden_objects = (policy.object_rules.hidden_objects if policy.object_rules else None) or []
        if any(_pattern_matches(p, ".".join(span.path)) for p in hidden_objects):
            return ShieldResult.denied("object is hidden")
        columns = _columns_for(span, table_columns)
        if columns is None:
            return ShieldResult.denied(
                f"no unambiguous column list for table {'.'.join(span.path)}"
            )
        source = query[span.start : span.end]
        built = _shield_table(span, source, columns, policy, filters, profile)
        if isinstance(built, str):
            return ShieldResult.denied(built)
        before = query[cursor : span.start]
        pieces.append(before)
        length += len(before)
        # Where the table's own name lands inside the subquery: the check below finds
        # every base table of the result and expects exactly these.
        expected.append((length + built.text.index(" FROM ") + len(" FROM "), span.path))
        pieces.append(built.text)
        length += len(built.text)
        cursor = span.end
        for rf in built.unpushed:
            if rf not in unpushed:
                unpushed.append(rf)
        post_masked.extend(c for c in built.post_masked if c not in post_masked)
    pieces.append(query[cursor:])
    shielded = "".join(pieces)

    try:
        found = find_base_tables(shielded)
    except ValueError as error:  # pragma: no cover - the shield emits only parseable SQL
        return ShieldResult.denied(f"the shielded query does not parse ({error})")
    if [(t.start, t.path) for t in found] != expected:  # pragma: no cover - defensive
        return ShieldResult.denied("the shielded query reads a table that is not shielded")

    # A filter no table took (an unqualified one naming a column no table has, say)
    # reached no subquery, so it is the post-execution pipeline's alone.
    for rf in filters:
        if rf not in unpushed and not any(
            _filter_column(rf, _columns_for(span, table_columns) or [])[0] is not None
            and _filter_applies(rf, span)
            for span in spans
        ):
            unpushed.append(rf)
    return ShieldResult(
        query=shielded,
        unpushable_filters=[rf for rf in filters if rf in unpushed],
        post_masked_columns=post_masked,
    )
