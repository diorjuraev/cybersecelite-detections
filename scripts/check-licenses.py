"""Require explicit license and provenance for every distributed detection."""

import csv
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
tracked = set(subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0"))
rules = {
    name for name in tracked
    if Path(name).suffix in {".kql", ".spl", ".yaml", ".yml"}
    and not name.startswith(".github/")
}
seen = set()
with (ROOT / "rule-licenses.csv").open(newline="") as stream:
    for row in csv.DictReader(stream):
        name = row["path"]
        if name in seen or name not in rules:
            raise SystemExit(f"Duplicate or unknown rule: {name}")
        seen.add(name)
        notice = row["notice"]
        if notice not in tracked or not (ROOT / notice).is_file():
            raise SystemExit(f"Missing tracked license for {name}")
        body = (ROOT / notice).read_text()
        if row["spdx"] == "Apache-2.0" and row["source"] == "CyberSecElite":
            valid = notice == "LICENSE" and "Apache License" in body and "Version 2.0" in body
        elif row["spdx"] == "MIT":
            valid = (row["source"].startswith("https://") and "Copyright" in body
                     and "Permission is hereby granted" in body and "THE SOFTWARE IS PROVIDED" in body)
        else:
            valid = False
        if not valid:
            raise SystemExit(f"Review license, origin and notice for {name}")
if rules != seen or not seen:
    raise SystemExit(f"Missing rule licenses: {sorted(rules - seen)}")
print(f"Verified license inventory for {len(seen)} tracked rule files")
