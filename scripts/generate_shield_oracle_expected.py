"""Generate the cross-SDK expectation file for the live-verified shield corpus.

The Python integration suite runs every query in sql-shield-oracle.json against real
Postgres and MySQL with the pre-execution check bypassed, and asserts that nothing the
policy withholds comes back. That proves the *text* Python emits is safe. This file pins
that text so TypeScript and .NET must emit it too -- otherwise their shield is only as
verified as the 77-case fixture, and the attack shapes live here.
"""
import json, sys
sys.path.insert(0, 'sdk/python/tolap-core')
from tolap_core.serialization import deserialize_effective_policy
from tolap_core.sql_rewriter import _resolve_profile
from tolap_core.sql_shield import normalize_table_columns, shield_query

corpus = json.load(open('fixtures/enforcement/sql-shield-oracle.json'))
policy = deserialize_effective_policy(corpus['policy'])
table_columns = {**corpus['tableColumns'],
                 'public.patients': corpus['tableColumns']['patients']}
columns = normalize_table_columns(table_columns)

cases = []
for case in corpus['cases']:
    for dialect in case['dialects']:
        r = shield_query(case['query'], policy, columns, _resolve_profile(dialect))
        entry = {'name': case['name'], 'dialect': dialect, 'query': case['query']}
        if r.query is not None:
            entry['shielded'] = r.query
            entry['postMaskedColumns'] = list(r.post_masked_columns)
        else:
            entry['reason'] = r.denial_reason
        cases.append(entry)

out = {
    "description": "The exact text the shield emits for every query in sql-shield-oracle.json.",
    "notes": (
        "Generated from the Python SDK, whose integration suite runs each of these shielded"
        " queries against live PostgreSQL and MySQL with the pre-execution check bypassed and"
        " asserts that no hidden value, no unmasked value and no filtered-out row comes back"
        " (tests/integration/test_sql_shield_oracle.py). Pinning the text here makes that"
        " live verification binding on all three SDKs: TypeScript and .NET must emit the same"
        " bytes. Policy and tableColumns live in sql-shield-oracle.json; regenerate with"
        " scripts/generate_shield_oracle_expected.py when the shield's output changes"
        " deliberately."
    ),
    "corpus": "enforcement/sql-shield-oracle.json",
    "cases": cases,
}
json.dump(out, open('fixtures/enforcement/sql-shield-oracle-expected.json', 'w'),
          indent=2, sort_keys=False)
print("cases", len(cases), "| shielded", sum(1 for c in cases if 'shielded' in c),
      "| refused", sum(1 for c in cases if 'reason' in c))
