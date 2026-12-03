"""Evaluate the shipped SPL numeric predicates in SQLite against vendor cutoffs."""
import re
import sqlite3
import unittest
from pathlib import Path

RULE = next(Path(__file__).resolve().parents[1].glob("cse-det-*.spl")).read_text()
VERSION = re.search(r'rex field=version "([^"]+)"', RULE)[1].replace("(?<", "(?P<")
CASES = re.search(r'first_fix=case\(([^)]+)\)', RULE)[1].split(",")
FIX = "CASE " + " ".join(f"WHEN {a} THEN {b}" for a, b in zip(CASES[::2], CASES[1::2])) + " END"
OLDER = re.search(r'older_branch=if\((.+),1,0\)', RULE)[1]
CHECKS = re.findall(r'if\((older_branch[^,]+),"(CVE-[\d-]+)",null\(\)\)', RULE)


def findings(version):
    parts = re.fullmatch(VERSION, version)
    if not parts:
        return set()
    with sqlite3.connect(":memory:") as db:
        results = set()
        for condition, cve in CHECKS:
            sql = f"""WITH v(major,minor,patch) AS (VALUES (?,?,?)),
                      bounds AS (SELECT {FIX} AS first_fix, ({OLDER}) AS older_branch,patch FROM v)
                      SELECT 1 FROM bounds WHERE {condition}"""
            if db.execute(sql, tuple(map(int, parts.groups()))).fetchone():
                results.add(cve)
        return results


class InstallerVersions(unittest.TestCase):
    def test_cutoffs(self):
        both = {"CVE-2026-132165", "CVE-2026-136716"}
        for branch, fix in [("10.6", 22), ("11.3", 22), ("11.4", 13)]:
            with self.subTest(branch=branch):
                self.assertEqual(findings(f"{branch}.{fix-1}"), both)
                self.assertEqual(findings(f"v{branch}.{fix}"), {"CVE-2026-136716"})
                self.assertEqual(findings(f"{branch}.{fix+1}"), set())
        for version in ["9.5.11", "10.5.99", "11.2.99"]:
            self.assertEqual(findings(version), both)
        for version in ["11.5.0", "12.0.0", "dev-main", "11.4.12-rc1"]:
            self.assertEqual(findings(version), set())


if __name__ == "__main__":
    unittest.main()
