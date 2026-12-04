"""Replay the nine verifier artifacts on Arch Linux with Bubblewrap."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile


ARCHIVE = Path(__file__).with_name("agent-instruction-ablation-2026-12-04-evidence.zip")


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
        entry = Path(scratch) / "entry"
        for row in results:
            label = row["blind"]
            packet = json.loads(evidence.read(f"trial/blind/{label}.json"))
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


if __name__ == "__main__":
    main()
