#!/usr/bin/env python3
"""Exercise privacy-export atomic writes inside an explicitly marked disposable VM."""
import argparse
import errno
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

FAULT_IDS = ("enospc", "readonly", "fsync-eio", "fsync-kill")
RECEIPT_LIMIT = 65536
EXPORT_LIMIT = 1024 * 1024  # The entire guest test volume is 1 MiB.


class ProductFailure(Exception):
    """A proven fault exposed a failed integrity or recovery assertion."""


def command(argv, **kwargs):
    return subprocess.run(argv, timeout=30, check=True, capture_output=True, **kwargs)


def validate_receipt(data):
    if not isinstance(data, dict):
        raise ValueError("invalid storage fault receipt")
    version = data.get("schema_version")
    rows = data.get("cases", [])
    if (type(version) is not int or version != 1 or data.get("scope") != "privacy-export-atomic-write"
            or data.get("complete") is not True or not isinstance(rows, list) or len(rows) != len(FAULT_IDS)):
        raise ValueError("incomplete storage fault coverage")
    required = set(FAULT_IDS)
    cases = []
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str) or row["id"] not in required
                or row.get("fault_observed") is not True or row.get("prior_preserved") is not True
                or row.get("recovered") is not True):
            raise ValueError("incomplete storage fault coverage")
        required.remove(row["id"])
        cases.append({key: row[key] for key in ("id", "fault_observed", "prior_preserved", "recovered")})
    return dict(schema_version=version, scope=data["scope"], complete=True, cases=cases)


def unique_object(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def reject_constant(value):
    raise ValueError("invalid JSON constant")


def read_regular(path, limit):
    # Do not block on a FIFO before the descriptor type can be checked.
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    original = path.lstat()
    if not stat.S_ISREG(original.st_mode):
        raise ValueError("storage evidence must be a regular file")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not os.path.samestat(original, info) or not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid storage evidence")
        content = stream.read(limit + 1)
    if len(content) != info.st_size:
        raise ValueError("storage evidence size changed during read")
    return content, info


def parse_json(content):
    try:
        return json.loads(content.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=reject_constant)
    except RecursionError as error:
        raise ValueError("JSON nesting too deep") from error


def read_receipt(path):
    content, _ = read_regular(path, RECEIPT_LIMIT)
    return validate_receipt(parse_json(content))


def read_export(path, phase):
    # Missing or invalid output violates the product contract. Other I/O
    # failures still indicate that the harness could not inspect the result.
    try:
        content, info = read_regular(path, EXPORT_LIMIT)
        data = parse_json(content)
    except (FileNotFoundError, ValueError) as error:
        raise ProductFailure(f"{phase}: missing or invalid export") from error
    if (not isinstance(data, dict) or data.get("scope") != "local"
            or not isinstance(data.get("local"), dict) or data.get("remote") is not None
            or not isinstance(data.get("exported_at"), str) or not data["exported_at"]):
        raise ProductFailure(f"{phase}: invalid local export")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise ProductFailure(f"{phase}: export is not private")
    return content


def cleanup_volume(target, bare, mounted):
    failure = None
    if mounted is not None:
        if not os.path.samestat(target.lstat(), mounted):
            raise ValueError("refusing to unmount a replaced storage volume")
        try:
            command(["umount", str(target)])
        except (OSError, subprocess.SubprocessError) as error:
            # A helper can fail or time out after the kernel detached the mount.
            failure = error

    # A failed mount command can also leave a live mount. Only remove the
    # original empty directory. rmdir refuses a mount even if the check raced.
    if not os.path.samestat(target.lstat(), bare):
        if failure is not None:
            raise failure
        raise ValueError("storage volume still mounted or replaced; retaining workspace")
    target.rmdir()
    shutil.rmtree(target.parent)
    if failure is not None:
        raise failure


def run(binary, token):
    import pwd
    marker = Path("/run/omg-qemu-storage-faults")
    if (os.geteuid() != 0 or marker.is_symlink() or not marker.is_file()
            or marker.stat().st_uid != 0 or stat.S_IMODE(marker.stat().st_mode) != 0o444
            or not re.fullmatch(r"[0-9a-f-]{36}", token) or marker.read_text().strip() != token):
        raise ValueError("explicit disposable-guest marker required")
    if command(["systemd-detect-virt", "--vm"], text=True).stdout.strip() not in ("kvm", "qemu"):
        raise ValueError("QEMU guest required")
    account = pwd.getpwnam("bench")
    binary = binary.resolve(strict=True)
    if not binary.is_relative_to(Path(account.pw_dir)) or binary.name != "omg":
        raise ValueError("guest release binary required")
    root = Path(tempfile.mkdtemp(prefix="omg-storage-faults-", dir=account.pw_dir))
    os.chown(root, account.pw_uid, account.pw_gid)
    target = root / "volume"
    target.mkdir()
    bare = target.lstat()
    mounted = None
    rows = []
    try:
        command(["mount", "-t", "tmpfs", "-o",
                 f"size=1m,mode=0700,uid={account.pw_uid},gid={account.pw_gid},nodev,nosuid,noexec",
                 "omg-storage-faults", str(target)])
        mounted = target.lstat()
        if os.path.samestat(mounted, bare) or not stat.S_ISDIR(mounted.st_mode):
            mounted = None
            raise ValueError("storage volume mount not established")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "USER": "bench", "LOGNAME": "bench",
               "XDG_CONFIG_HOME": str(root / "config"), "XDG_DATA_HOME": str(root / "data"),
               "XDG_CACHE_HOME": str(root / "cache"), "OMG_DATA_DIR": str(root / "data"),
               "CI": "1", "OMG_NO_UPDATE_CHECK": "1", "OMG_TELEMETRY": "0", "NO_COLOR": "1"}
        output = target / "export.json"
        prefix = ["setpriv", f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}",
                  "--clear-groups", "--no-new-privs"]
        product = [str(binary), "privacy", "export", "--output", str(output)]

        def export(extra=()):
            return subprocess.run(prefix + list(extra) + product, cwd=root, env=env,
                                  capture_output=True, timeout=30, check=False)

        def recovered():
            if export().returncode != 0:
                raise ProductFailure("export did not recover after fault removal")
            return read_export(output, "recovery")

        before = recovered()
        for fault in FAULT_IDS:
            trace = root / "sync.trace"
            observed = False
            if fault == "enospc":
                try:
                    with (target / "filler").open("wb", buffering=0) as stream:
                        for _ in range(512):
                            stream.write(b"x" * 4096)
                except OSError as error:
                    if error.errno != errno.ENOSPC:
                        raise
                    observed = True
                result = export()
                (target / "filler").unlink()
            elif fault == "readonly":
                command(["mount", "-o", "remount,ro", str(target)])
                try:
                    (target / "probe").write_bytes(b"x")
                except OSError as error:
                    if error.errno != errno.EROFS:
                        raise
                    observed = True
                result = export()
                command(["mount", "-o", "remount,rw", str(target)])
            else:
                injection = "error=EIO" if fault == "fsync-eio" else "signal=SIGKILL"
                result = export(["strace", "-f", "-yy", "-o", str(trace),
                                 "-e", "trace=fsync,fdatasync",
                                 "-e", f"inject=fsync:{injection}:when=1"])
                text = trace.read_text()
                # Require the interrupted sync to concern a file in this test
                # volume, not unrelated initialization before the export.
                observed = any("fsync(" in line and str(target) + "/" in line
                               and ("EIO" in line if fault == "fsync-eio" else True)
                               for line in text.splitlines())
                if fault == "fsync-eio":
                    observed = observed and "(INJECTED)" in text
                else:
                    observed = observed and "killed by SIGKILL" in text and result.returncode in (-9, 137)
            if not observed:
                raise ValueError(f"{fault}: fault activation not proven")
            if result.returncode == 0 or read_export(output, fault) != before:
                raise ProductFailure(f"{fault}: fault was active but refusal or prior export integrity failed")
            before = recovered()
            rows.append(dict(id=fault, fault_observed=True, prior_preserved=True, recovered=True))
        receipt = dict(schema_version=1, scope="privacy-export-atomic-write", complete=True, cases=rows)
        return validate_receipt(receipt)
    finally:
        cleanup_volume(target, bare, mounted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--token")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.receipt:
        print(json.dumps(read_receipt(args.receipt)))
        return
    if not args.binary or not args.token:
        parser.error("--binary and --token are required inside the guest")
    print(json.dumps(run(args.binary, args.token)))


if __name__ == "__main__":
    try:
        main()
    except ProductFailure as error:
        print(json.dumps(dict(schema_version=1, scope="privacy-export-atomic-write", complete=False,
                              failure_kind="product", error=str(error))))
        print(f"PRODUCT_FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"HARNESS_ERROR: {error}", file=sys.stderr)
        raise SystemExit(120)
