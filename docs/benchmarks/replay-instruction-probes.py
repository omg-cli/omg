"""Replay the nine verifier artifacts on Arch Linux with Bubblewrap."""

import hashlib
from collections import Counter
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import zipfile


ARCHIVE = Path(__file__).with_name("agent-instruction-ablation-2026-12-04-evidence.zip")
ENTRY_PATH = ".pi/skills/verify-omg/bin/verify-omg"


def verify_access(archive, evidence, results):
    units = evidence["units"]
    if units.keys() != {r["id"] for r in results}:
        raise ValueError("Access receipts and completed workers differ")
    summaries = json.loads(archive.read("trial/access-and-usage.json"))["arm"]
    if set(summaries) != {"A", "B", "C"}:
        raise ValueError("Access summary is missing a trial condition")
    listed_counts = {}
    for arm, summary in summaries.items():
        directory = f"trial/conditions/{arm}"
        docs = set(json.loads(archive.read(f"{directory}/inventory.json")))
        root = archive.read(f"{directory}/AGENTS.md").decode().replace("\r\n", "\n")
        common = evidence["common"]
        intro = (common["before_root"] + "\n<automatically_loaded_root_guidance>\n" + root
                 + "\n</automatically_loaded_root_guidance>\n" + common["after_root"])
        workers = [r for r in results if r["arm"] == arm]
        actions, reads = Counter(), Counter()
        listed = set()
        for worker in workers:
            history = []
            rounds = units[worker["id"]]
            if len(rounds) != worker["rounds"]:
                raise ValueError(f"Round count differs for {worker['id']}")
            for i, turn in enumerate(rounds, 1):
                prompt = (intro + f"\n\nRound {i} of 6. Prior actions and observations for this task:\n"
                          + json.dumps(history, ensure_ascii=False))
                if hashlib.sha256(prompt.encode()).hexdigest() != turn["input_sha256"]:
                    raise ValueError(f"Input digest differs for {worker['id']} round {i}")
                if set(turn["native_item_types"]) != {"agent_message"}:
                    raise ValueError(f"Unexpected native event for {worker['id']} round {i}")
                exchange = turn["exchange"]
                for action, observation in zip(exchange["actions"], exchange["observations"], strict=True):
                    op = action["tool"]
                    actions[op] += 1
                    if op == "list":
                        listed.update(observation.splitlines())
                    elif op == "read":
                        if action["path"] != ENTRY_PATH:
                            raise ValueError(f"Unexpected file access for {worker['id']}: {action['path']}")
                        reads[action["path"]] += 1
                history.append(exchange)
        unseen = docs - reads.keys() - {"AGENTS.md"}
        if (actions != summary["actions"] or reads != summary["read_counts"]
                or len(workers) != summary["automatic_root"]
                or sorted(unseen) != summary["never_opened_or_injected"]
                or {p: n for p, n in reads.items() if p in docs} != summary["explicit_doc_opens"]):
            raise ValueError(f"Access summary differs for condition {arm}")
        listed_counts[arm] = len(listed & unseen)
    return listed_counts


def verify_packet_diff(packet, entry_blob):
    patch = (packet["diff"] + "\n").encode()
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / ENTRY_PATH
        target.parent.mkdir(parents=True)
        target.write_bytes(packet["installed_entry_point"].encode())
        args = ["git", "-c", "core.autocrlf=false", "apply", "--no-index"]
        stats = subprocess.run([*args, "--numstat", "-z"], cwd=directory,
                               input=patch, capture_output=True, check=True)
        paths = [line.split(b"\t", 2)[-1] for line in stats.stdout.split(b"\0") if line]
        if paths != [ENTRY_PATH.encode()]:
            raise ValueError(f"Unexpected diff paths for packet {packet['packet']}")
        applied = subprocess.run([*args, "--reverse"], cwd=directory, input=patch, capture_output=True)
        if applied.returncode or not target.is_file():
            raise ValueError(f"Judged diff does not match the artifact for packet {packet['packet']}")
        base = target.read_bytes()
        actual = hashlib.sha1(f"blob {len(base)}\0".encode() + base).hexdigest()
        if actual != entry_blob:
            raise ValueError(f"Judged diff reconstructs a different baseline for packet {packet['packet']}")
        return base.decode("utf-8")


def verify_file_history(source, rounds, artifact):
    for turn in rounds:
        exchange = turn["exchange"]
        for action, observation in zip(exchange["actions"], exchange["observations"], strict=True):
            op = action["tool"]
            if op not in ("read", "replace"):
                continue
            if action["path"] != ENTRY_PATH:
                raise ValueError("Unexpected path in worker file history")
            if op == "read":
                args = action["args"]
                start = int(args[0]) if args else 1
                end = int(args[1]) if len(args) == 2 else start + 239
                lines = source.splitlines(keepends=True)
                expected = "".join(lines[start - 1:min(end, start + 239)])[:26000]
            else:
                old = action["old"]
                matches = source.count(old)
                if matches == 1:
                    source = source.replace(old, action["new"], 1)
                    expected = "Changed"
                else:
                    expected = f"Expected one exact original occurrence; matched {matches}"
            if expected != observation:
                raise ValueError(f"Recorded {op} observation differs from the source")
    if source != artifact:
        raise ValueError("Worker edits did not produce the installed artifact")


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
        rounds = json.loads(evidence.read("trial/round-evidence.json"))
        listed = verify_access(evidence, rounds, results)
        print(f"Optional document names listed without reading: {listed}")
        baselines = json.loads(evidence.read("trial/reproducibility.json"))
        blobs = {row["id"]: row["entry_blob"] for row in baselines}
        if (len(blobs) != len(baselines) or blobs.keys() != {r["id"] for r in results}
                or len(set(blobs.values())) != 1):
            raise ValueError("Workers must share one baseline entry and have distinct receipts")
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
            source = verify_packet_diff(packet, blobs[row["id"]])
            verify_file_history(source, rounds["units"][row["id"]], packet["installed_entry_point"])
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
            behavior = json.loads(run.stdout)
            if behavior != packet["behavior"]:
                raise SystemExit(f"Packet {label}: replayed probe results or output samples differ")
            observed = behavior["probes"]
            print(f"Packet {label}: {sum(observed)}/{len(observed)}")
        print(f"Median scores: {medians}. Selected condition: {selected}.")


if __name__ == "__main__":
    main()
