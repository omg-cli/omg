"""Verify archived instruction claims against the frozen OMG source tree."""

from bisect import bisect_left
from collections import Counter, defaultdict
import argparse
import csv
from hashlib import sha256
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import zipfile


ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = Path(__file__).with_name("agent-instruction-ablation-2026-12-04-evidence.zip")
REVISION = "96551830924cabbc65b023ed244963d12c6b6036"
RECOVERY_REVISION = "6fda77ff3616037c6fbedc865261d52c786c4f73"
ASCII_WHITESPACE = b" \t\r\n\v\f"
COVERAGE_FIELDS = ("path", "audience", "bytes", "spans", "status", "unclassified_nonwhitespace_bytes")


def verify_spans(path, source, claims, *, complete=False):
    newlines = [i for i, byte in enumerate(source) if byte == 10]
    previous_end = 0
    uncovered = 0
    for row in sorted(claims, key=lambda item: int(item["byte_start"])):
        start, end = int(row["byte_start"]), int(row["byte_end_exclusive"])
        if not previous_end <= start < end <= len(source):
            raise ValueError(f"{path}: invalid or overlapping range [{start}, {end})")
        uncovered += len(source[previous_end:start].translate(None, ASCII_WHITESPACE))
        lines = (bisect_left(newlines, start) + 1, bisect_left(newlines, end - 1) + 1)
        if lines != (int(row["start_line"]), int(row["end_line"])):
            raise ValueError(f"{path}: line numbers disagree with bytes [{start}, {end})")
        expected = row.get("clause_sha256") or row["source_clause"].removeprefix("sha256:")
        clause = source[start:end]
        if "clause_sha256" in row:
            clause = clause.decode("utf-8").strip().encode("utf-8")
        if sha256(clause).hexdigest() != expected:
            raise ValueError(f"{path}: claim digest differs for [{start}, {end})")
        previous_end = end
    uncovered += len(source[previous_end:].translate(None, ASCII_WHITESPACE))
    if complete and uncovered:
        raise ValueError(f"{path}: {uncovered} unclassified nonwhitespace bytes")
    return uncovered


def table(archive, name):
    rows = list(csv.DictReader(io.StringIO(archive.read(name).decode("utf-8")), delimiter="\t"))
    if name.startswith("claims/"):
        for line, row in enumerate(rows, 2):
            if not (row.get("decision") or row.get("classification") or "").strip():
                raise ValueError(f"{name}:{line}: missing classification")
    return rows


def claim_id(row):
    return tuple(row[key] for key in ("path", "byte_start", "byte_end_exclusive", "clause_sha256"))


def git_source(path, revision=REVISION):
    return subprocess.check_output(["git", "cat-file", "blob", f"{revision}:{path}"], cwd=ROOT)


def frozen_paths():
    listing = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", REVISION], cwd=ROOT)
    return listing.decode().split("\0")[:-1]


def verify_inventory_paths(inventory, paths, bundle):
    required = {"vendor/ci-coder-skills/bundle.json!" + member for member in bundle}
    for name in paths:
        path = PurePosixPath(name)
        if (path.suffix.lower() in {".md", ".mdc", ".mdx", ".rst", ".adoc"}
                or path.name in {".cursorrules", ".clinerules"}
                or {"skills", ".cursor", ".clinerules"}.intersection(path.parts)):
            required.add(name)
    missing = required.difference(inventory)
    if missing:
        raise ValueError("Missing frozen inventory entries: " + ", ".join(sorted(missing)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-tsv", type=Path, help="export source-by-source classification coverage")
    args = parser.parse_args()
    with zipfile.ZipFile(ARCHIVE) as archive:
        recorded = table(archive, "inventory/classification-coverage.tsv")
        inventory = {}
        for row in table(archive, "inventory/frozen.tsv") + table(archive, "inventory/supplemental-sources.tsv"):
            if row["path"] in inventory:
                raise ValueError(f"Duplicate source inventory entry: {row['path']}")
            inventory[row["path"]] = row
        baseline = table(archive, "claims/baseline.tsv")
        resolutions = table(archive, "claims/resolutions.tsv")
        decisions = {claim_id(r): r["decision"] for r in resolutions}
        if len(decisions) != len(resolutions) or decisions.keys() != {
            claim_id(r) for r in baseline if r["decision"] == "unresolved"
        }:
            raise ValueError("Resolution keys must match the initially unresolved baseline claims")
        by_path = defaultdict(list)
        for row in baseline:
            by_path[row["path"]].append(row)
        for name in archive.namelist():
            if name.startswith("claims/") and name.endswith(".tsv") and name not in (
                "claims/baseline.tsv", "claims/resolutions.tsv"
            ):
                for row in table(archive, name):
                    by_path[row["path"]].append(row)

    bundle = json.loads(git_source("vendor/ci-coder-skills/bundle.json"))["files"]
    verify_inventory_paths(inventory, frozen_paths(), bundle)
    checked = 0
    unavailable = 0
    if by_path.keys() - inventory.keys():
        raise ValueError("Claims reference sources missing from the frozen inventory")
    coverage = []
    for path, record in sorted(inventory.items()):
        claims = by_path.get(path, [])
        complete = record["audience"] in {
            "checkout-agent-guidance", "on-demand-checkout-skill", "active-worker-entry",
            "mixed-design-plan-or-handoff", "worker-skill-source", "on-demand-worker-library",
        } or path in {
            "docs/ci-cd-architecture.md",
            "tests/contracts/README.md",
        }
        origin = record["provenance"]
        if origin == "virtual-member":
            container, member = path.split("!", 1)
            if container != "vendor/ci-coder-skills/bundle.json":
                raise ValueError(f"Unexpected skill bundle {container}")
            source = bundle[member]["content"].encode("utf-8")
        elif origin == f"git:{REVISION}":
            source = git_source(path)
        elif origin == "authored-untracked" and path == "docs/superpowers/plans/2026-11-30-advisory-assessment-pilot.md":
            source = git_source(path, RECOVERY_REVISION)
        elif origin in {"ignored-local", "authored-untracked"}:
            local = (ROOT / path).resolve()
            if not local.is_relative_to(ROOT):
                raise ValueError(f"Unexpected local source {path}")
            if not local.is_file():
                print(f"Missing local source: {path} ({len(claims)} spans)")
                unavailable += len(claims)
                coverage.append((path, record["audience"], record["bytes"], len(claims), "unavailable", ""))
                continue
            source = local.read_bytes()
        else:
            raise ValueError(f"Unknown provenance for {path}: {origin}")
        digest = sha256(source).hexdigest()
        if len(source) != int(record["bytes"]) or digest != record["sha256"]:
            raise ValueError(f"{path}: source differs from its frozen inventory")
        if not claims and not complete:
            coverage.append((path, record["audience"], len(source), 0, "inventory only", ""))
            continue
        if any(r.get("frozen_file_sha256", digest) != digest for r in claims):
            raise ValueError(f"{path}: supplemental source digest differs")
        uncovered = verify_spans(path, source, claims, complete=complete)
        coverage.append((path, record["audience"], len(source), len(claims),
                         "partial" if uncovered else "complete", uncovered))
        checked += len(claims)
    recorded_by_path = {row["path"]: row for row in recorded}
    for row in coverage:
        path = row[0]
        fields = COVERAGE_FIELDS[:4] if row[4] == "unavailable" else COVERAGE_FIELDS
        expected = recorded_by_path.pop(path, {})
        if any(str(value) != expected.get(field) for field, value in zip(fields, row)):
            raise ValueError(f"{path}: measured coverage differs from archived coverage")
    if recorded_by_path or len(recorded) != len(coverage):
        raise ValueError("Unexpected or duplicate sources in archived coverage")
    if args.coverage_tsv:
        with args.coverage_tsv.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
            writer.writerow(COVERAGE_FIELDS)
            writer.writerows(coverage)
    statuses = Counter(row[4] for row in coverage)
    print("Source coverage:", json.dumps(statuses, sort_keys=True))
    totals = Counter(decisions.get(claim_id(r), r["decision"]) for r in baseline)
    print("Baseline decisions:", json.dumps(totals, sort_keys=True))
    print(f"Verified {checked} claim spans. Unavailable local spans: {unavailable}.")
    return 1 if statuses["unavailable"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
