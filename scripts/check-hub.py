"""Compare every repository rule with a local frontend tree or the public hub."""

import argparse
import json
import re
from pathlib import Path
from subprocess import check_output

ROOT = Path(__file__).resolve().parents[1]
HUB = "https://cybersecelite.com"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--frontend", type=Path, help="Read generated files from this checkout")
args = parser.parse_args()


def read_artifact(route):
    if args.frontend:
        return (args.frontend / route.lstrip("/")).read_bytes()
    return check_output([
        "curl", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--max-time", "30",
        "--retry", "2", "--user-agent",
        "CyberSecElite-Hub-Parity/1.0 (+https://github.com/diorjuraev/cybersecelite-detections)",
        HUB + route,
    ])


index = json.loads(read_artifact("/intelligence/detections.json"))
expected = {}
for rule in index["detections"]:
    route = rule["artifact_path"]
    if not re.fullmatch(r"/intelligence/detections/[a-z0-9-]+/[a-z0-9-]+\.(spl|kql|yml|yaml)", route):
        raise SystemExit(f"Unexpected artifact path: {route}")
    if Path(route).stem != rule["id"] or rule["id"] in expected:
        raise SystemExit(f"Invalid or duplicate rule ID: {rule['id']}")
    expected[rule["id"]] = route

if not expected or len(expected) != index["detection_count"]:
    raise SystemExit("Hub count differs from the indexed rule IDs")

actual = {}
for path in ROOT.rglob("*"):
    if path.suffix not in {".spl", ".kql", ".yml", ".yaml"} or ".github" in path.parts:
        continue
    if path.stem in actual:
        raise SystemExit(f"Duplicate repository rule ID: {path.stem}")
    actual[path.stem] = path

errors = []
for rule_id in sorted(expected.keys() | actual.keys()):
    if rule_id not in expected:
        errors.append(f"Only in repository: {actual[rule_id].relative_to(ROOT)}")
    elif rule_id not in actual:
        errors.append(f"Only in hub: {expected[rule_id]}")
    elif actual[rule_id].name != Path(expected[rule_id]).name or actual[rule_id].read_bytes() != read_artifact(expected[rule_id]):
        errors.append(f"Different artifact: {rule_id}")
if errors:
    raise SystemExit("\n".join(errors))
print(f"{index['release_id']}: all {len(actual)} IDs, filenames and file contents match")
