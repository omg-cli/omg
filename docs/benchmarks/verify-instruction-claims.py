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
CLASSIFICATIONS = {
    "restates code or types", "mechanically enforceable", "irreducible judgment call",
    "non-normative evidence or metadata", "outside current worker scope", "unresolved",
}
COVERAGE_FIELDS = ("path", "audience", "bytes", "spans", "status", "unclassified_nonwhitespace_bytes")
BUNDLE = "vendor/ci-coder-skills/bundle.json"
CURRENT_FIELDS = ("path", "current_role", "baseline_bytes", "current_bytes",
                  "baseline_sha256", "current_sha256", "status")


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
            category = row.get("decision") or row.get("classification") or ""
            if not category.strip():
                raise ValueError(f"{name}:{line}: missing classification")
            if category not in CLASSIFICATIONS:
                raise ValueError(f"{name}:{line}: unknown classification {category!r}")
            if name not in {"claims/baseline.tsv", "claims/resolutions.tsv"} and not row.get("frozen_file_sha256"):
                raise ValueError(f"{name}:{line}: missing frozen_file_sha256")
    return rows


def claim_id(row):
    return tuple(row[key] for key in ("path", "byte_start", "byte_end_exclusive", "clause_sha256"))


def git_source(path, revision=REVISION):
    return subprocess.check_output(["git", "cat-file", "blob", f"{revision}:{path}"], cwd=ROOT)


def frozen_paths():
    listing = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", REVISION], cwd=ROOT)
    return listing.decode().split("\0")[:-1]


def is_document(name):
    path = PurePosixPath(name)
    return (path.suffix.lower() in {".md", ".mdc", ".mdx", ".rst", ".adoc"}
            or path.name in {".cursorrules", ".clinerules"}
            or bool({"skills", ".cursor", ".clinerules"}.intersection(path.parts)))


def verify_inventory_paths(inventory, paths, bundle):
    required = {BUNDLE + "!" + member for member in bundle}
    required.update(name for name in paths if is_document(name))
    missing = required.difference(inventory)
    if missing:
        raise ValueError("Missing frozen inventory entries: " + ", ".join(sorted(missing)))


def working_bytes(name):
    path = ROOT / name
    if not path.is_relative_to(ROOT) or path.resolve() != path:
        raise ValueError(f"Unexpected working source path: {name}")
    return path.read_bytes() if path.is_file() else None


def export_current_inventory(destination, inventory):
    def git_paths(*flags):
        output = subprocess.check_output(["git", "ls-files", "-z", *flags], cwd=ROOT)
        return set(output.decode().split("\0")[:-1])

    tracked = git_paths("--cached")
    untracked = git_paths("--others", "--exclude-standard")
    raw_bundle = working_bytes(BUNDLE)
    members = json.loads(raw_bundle)["files"] if raw_bundle is not None else {}
    prefix = BUNDLE + "!"
    names = set(inventory) | {prefix + member for member in members}
    names.update(name for name in tracked | untracked if is_document(name))
    rows = []
    for name in sorted(names):
        prior = inventory.get(name, {})
        if name.startswith(prefix):
            member = members.get(name[len(prefix):])
            data = member["content"].encode() if member is not None else None
            role = "virtual-member"
        else:
            data = working_bytes(name)
            if prior.get("provenance") == "ignored-local" and name not in tracked | untracked:
                role = "ignored-local"
            else:
                role = "tracked" if name in tracked else "untracked" if data is not None else "retired"
        digest = sha256(data).hexdigest() if data is not None else ""
        if data is None:
            status = "unavailable" if role == "ignored-local" else "retired"
        elif not prior:
            status = "new"
        else:
            status = "unchanged" if digest == prior["sha256"] else "changed"
        rows.append((name, role, prior.get("bytes", ""), len(data) if data is not None else "",
                     prior.get("sha256", ""), digest, status))
    with destination.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(CURRENT_FIELDS)
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--coverage-tsv", type=Path, help="export source-by-source classification coverage")
    mode.add_argument("--current-inventory-tsv", type=Path,
                      help="compare the working tree with the frozen source inventory and exit")
    args = parser.parse_args()
    with zipfile.ZipFile(ARCHIVE) as archive:
        inventory = {}
        for row in table(archive, "inventory/frozen.tsv") + table(archive, "inventory/supplemental-sources.tsv"):
            if row["path"] in inventory:
                raise ValueError(f"Duplicate source inventory entry: {row['path']}")
            inventory[row["path"]] = row
        if args.current_inventory_tsv:
            export_current_inventory(args.current_inventory_tsv, inventory)
            return 0
        recorded = table(archive, "inventory/classification-coverage.tsv")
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

    bundle = json.loads(git_source(BUNDLE))["files"]
    tracked = set(frozen_paths())
    verify_inventory_paths(inventory, tracked, bundle)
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
        if path in tracked and origin != f"git:{REVISION}":
            raise ValueError(f"{path}: provenance must identify the frozen Git revision")
        if path.startswith(BUNDLE + "!") and origin != "virtual-member":
            raise ValueError(f"{path}: provenance must identify a virtual bundle member")
        if origin == "virtual-member":
            container, member = path.split("!", 1)
            if container != BUNDLE:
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
    for claims in by_path.values():
        totals.update(row["classification"] for row in claims if "classification" in row and "decision" not in row)
    print("All decisions:", json.dumps(totals, sort_keys=True))
    print(f"Verified {checked} claim spans. Unavailable local spans: {unavailable}.")
    return 1 if statuses["unavailable"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
