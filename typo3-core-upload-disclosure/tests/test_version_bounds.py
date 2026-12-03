"""Check shipped SPL version boundaries offline, without a Splunk runtime."""

import re
import sqlite3
import unittest
from pathlib import Path

RULE = next(Path(__file__).resolve().parents[1].glob("*.spl")).read_text()
# This small adapter evaluates the actual SPL case() mappings and numeric
# predicate in SQLite. Splunk's rex extraction uses named capture groups.
PATTERN = re.search(r'rex field=version "([^"]+)"', RULE)[1].replace("(?<", "(?P<")
PREDICATE = re.search(r"\| where isnotnull\(fixed_minor\) AND (.+)", RULE)[1]


def branch_case(field):
    pairs = re.search(rf"{field}=case\(([^)]+)\)", RULE)[1].split(",")
    return "CASE " + " ".join(
        f"WHEN {test} THEN {value}" for test, value in zip(pairs[::2], pairs[1::2])
    ) + " END"


def matches(version):
    parsed = re.fullmatch(PATTERN, version)
    if not parsed:
        return False
    query = f"""
        WITH parsed(major, minor, patch) AS (VALUES (?, ?, ?)),
        bounds AS (
            SELECT *, {branch_case('fixed_minor')} AS fixed_minor,
                      {branch_case('fixed_patch')} AS fixed_patch FROM parsed
        )
        SELECT 1 FROM bounds WHERE fixed_minor IS NOT NULL AND {PREDICATE}
    """
    with sqlite3.connect(":memory:") as db:
        return db.execute(query, tuple(map(int, parsed.groups()))).fetchone() is not None


class Typo3VersionBounds(unittest.TestCase):
    def test_vendor_cutoffs(self):
        for major, minor, patch in [(10, 4, 63), (11, 5, 57), (12, 4, 52), (13, 4, 40), (14, 3, 12)]:
            with self.subTest(major=major):
                self.assertTrue(matches(f"{major}.0.0"))
                self.assertTrue(matches(f"v{major}.{minor}.{patch - 1}"))
                self.assertFalse(matches(f"{major}.{minor}.{patch}"))
                self.assertFalse(matches(f"{major}.{minor + 1}.0"))

    def test_unassessed_versions(self):
        for version in ["9.5.0", "15.0.0", "", "dev-main", "13.4.39-rc1"]:
            with self.subTest(version=version):
                self.assertFalse(matches(version))


if __name__ == "__main__":
    unittest.main()
