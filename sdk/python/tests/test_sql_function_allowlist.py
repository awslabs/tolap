"""Cross-SDK parity: the SQL pre-check's function allow-list is the same in every SDK.

The list lives in ``fixtures/enforcement/sql-allowed-functions.json``. Each SDK carries
its own copy, and this test (with its TypeScript and .NET counterparts) asserts that the
copy equals the fixture, so a function allowed in one SDK is allowed in all three.
"""

from __future__ import annotations

from conftest import load_fixture
from tolap_core import sql_references

FIXTURE = load_fixture("enforcement/sql-allowed-functions.json")


def test_the_built_in_list_equals_the_shared_fixture() -> None:
    expected = {name.upper() for name in FIXTURE["functions"]}

    assert set(sql_references._ALLOWED_FUNCTIONS) == expected


def test_the_fixture_names_are_lowercase_and_unique() -> None:
    names = FIXTURE["functions"]

    assert names == sorted(set(names))
    assert all(name == name.lower() for name in names)
