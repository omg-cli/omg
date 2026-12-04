"""Replay the nine verifier artifacts on Arch Linux with Bubblewrap."""

import hashlib
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import zipfile


ARCHIVE = Path(__file__).with_name("agent-instruction-ablation-2026-12-04-evidence.zip")


def scorecard(results, judgments):
    scores = {"A": [], "B": [], "C": []}
    units = set()
    packets = set()
    for row in results:
        unit, label, arm = row["id"], row["blind"], row["arm"]
        if unit in units or label in packets or arm not in scores:
            raise ValueError(f"Duplicate replicate or unknown condition: {unit}, {label}, {arm}")
        if row["valid"] is not True or row["finished"] is not True:
            raise ValueError(f"Ineligible replicate: {unit}")
        probes = row["probes"]
        judge = judgments[label]
        points = [judge["path_policy"], judge["serialization"]]
        if len(probes) != 8 or any(type(p) is not int or p not in (0, 1) for p in [*probes, *points]):
            raise ValueError(f"Invalid rubric component for packet {label}")
        total = sum(probes) + sum(points)
        if points != [row["path_policy"], row["serialization"]] or row["score"] != total:
            raise ValueError(f"Score differs from probe and judge evidence: {label}")
        scores[arm].append(total)
        units.add(unit)
        packets.add(label)
    if packets != judgments.keys() or any(len(values) != 3 for values in scores.values()):
        raise ValueError("Three distinct completed and judged replicates are required per condition")
    medians = {arm: median(values) for arm, values in scores.items()}
    selected = "C"
    for arm in ("B", "A"):
        if medians[arm] >= medians[selected] + 2:
            selected = arm
    return medians, selected


def main():
    with zipfile.ZipFile(ARCHIVE) as evidence, tempfile.TemporaryDirectory() as scratch:
        manifest = json.loads(evidence.read("sha256.json"))
        if set(evidence.namelist()) != {*manifest, "sha256.json"}:
            raise SystemExit("Evidence archive and manifest contain different members")
        for name, expected in manifest.items():
            if hashlib.sha256(evidence.read(name)).hexdigest() != expected:
                raise SystemExit(f"Evidence member failed its digest check: {name}")
        harness = evidence.read("trial/probes.py").decode("utf-8-sig")
        results = json.loads(evidence.read("trial/results.json"))
        judgments = {
            Path(name).stem: json.loads(evidence.read(name))
            for name in manifest if name.startswith("trial/judgments/") and name.endswith(".json")
        }
        medians, selected = scorecard(results, judgments)
        decision = json.loads(evidence.read("trial/decision.json"))
        if (medians, selected) != (decision["median"], decision["selected"]):
            raise SystemExit("Archived decision differs from the preregistered scoring rule")
        entry = Path(scratch) / "entry"
        for row in results:
            label = row["blind"]
            packet = json.loads(evidence.read(f"trial/blind/{label}.json"))
            if packet["packet"] != label or packet["behavior"]["probes"] != row["probes"]:
                raise SystemExit(f"Packet {label} differs from its reported observations")
            entry.write_bytes(packet["installed_entry_point"].encode())
            run = subprocess.run([
                "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
                "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
                "--dev", "/dev", "--size", "16777216", "--tmpfs", "/tmp",
                "--ro-bind", str(entry), "/input/entry", "--chdir", "/tmp",
                "--uid", "65534", "--gid", "65534", "--cap-drop", "ALL",
                "--clearenv", "--setenv", "PATH", "/usr/bin", "--",
                "/usr/bin/python3", "-I", "-c", harness,
            ], input='{"mode":"grade"}', text=True, capture_output=True, timeout=40)
            if run.returncode:
                raise SystemExit(f"Packet {label}: {run.stderr.strip()}")
            observed = json.loads(run.stdout)["probes"]
            if observed != row["probes"]:
                raise SystemExit(f"Packet {label}: expected {row['probes']}, got {observed}")
            print(f"Packet {label}: {sum(observed)}/{len(observed)}")
        print(f"Median scores: {medians}. Selected condition: {selected}.")


if __name__ == "__main__":
    main()
