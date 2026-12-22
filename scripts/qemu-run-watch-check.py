#!/usr/bin/env python3
"""Prove that `omg run --watch smoke` reruns after one source edit in a PTY."""

import argparse
import errno
import json
import math
import os
from pathlib import Path
import pty
import select
import signal
import stat
import sys
import time


READY = b"Watching for changes..."
RERUN = b"File changed, re-running"
TASK_OUTPUT = b"smoke-task-ok"
MARKER_LINE = "omg-qemu-watch-run"
MAX_OUTPUT = 65536


class WatchFailure(Exception):
    pass


def marker_count(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return 0
    with os.fdopen(fd, encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise WatchFailure("watch task marker is not a regular file")
        lines = stream.read(2 * (len(MARKER_LINE) + 1) + 1).splitlines()
    if any(line != MARKER_LINE for line in lines):
        raise WatchFailure("watch task marker contains unexpected data")
    return len(lines)


def edit_trigger(trigger, original):
    # The watcher has already run a task in the fixture. Never truncate a
    # replacement file or follow a redirected src directory.
    directory = os.open(trigger.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(trigger.name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            current = os.fstat(fd)
            if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                    or not os.path.samestat(original, current)):
                raise WatchFailure("watch trigger was replaced")
            stream.truncate(0)
            stream.write(b"changed once\n")
    finally:
        os.close(directory)


def run(binary, fixture, phase_timeout=20.0, quiet_seconds=8.0,
        shutdown_timeout=5.0, rerun_timeout=4.0):
    fixture = fixture.resolve(strict=True)
    trigger = fixture / "src" / "watch-trigger.txt"
    marker = fixture / "watch-runs.marker"
    receipt = fixture / "watch-evidence.json"
    if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
        raise WatchFailure("watch binary is unavailable")
    if (trigger.parent.is_symlink() or not trigger.is_file() or trigger.is_symlink()
            or any(path.exists() or path.is_symlink() for path in (marker, receipt))):
        raise WatchFailure("watch fixture is not clean")
    original = trigger.stat()
    if original.st_nlink != 1 or original.st_size != len(b"initial\n") or trigger.read_bytes() != b"initial\n":
        raise WatchFailure("watch trigger is not pristine")

    child, master = pty.fork()
    if child == 0:
        os.chdir(fixture)
        os.execv(str(binary), [str(binary), "run", "--watch", "smoke"])

    output = bytearray()
    status = None

    def group_exists():
        try:
            os.killpg(child, 0)
        except ProcessLookupError:
            return False
        return True

    def poll():
        nonlocal status
        if status is None:
            pid, observed = os.waitpid(child, os.WNOHANG)
            if pid:
                status = observed
        if len(output) >= MAX_OUTPUT:
            raise WatchFailure("watch output exceeded limit")
        readable, _, _ = select.select([master], [], [], 0.05)
        if readable:
            try:
                chunk = os.read(master, min(4096, MAX_OUTPUT - len(output)))
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                chunk = b""
            output.extend(chunk)
            if b"Task failed:" in output:
                raise WatchFailure("watch task reported failure")
        return bytes(output)

    def wait_until(label, predicate, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            content = poll()
            count = marker_count(marker)
            if count > (1 if label == "initial run" else 2):
                raise WatchFailure("watch task ran too many times")
            if predicate(content, count):
                return
            if status is not None:
                raise WatchFailure(f"watch process exited before {label}")
        raise WatchFailure(f"watch process timed out waiting for {label}")

    def quiet(label, expected_count):
        deadline = time.monotonic() + quiet_seconds
        while time.monotonic() < deadline:
            content = poll()
            if status is not None or marker_count(marker) != expected_count:
                raise WatchFailure(f"watch process changed during {label}")
            if content.count(RERUN) != expected_count - 1 or content.count(TASK_OUTPUT) != expected_count:
                raise WatchFailure(f"watch process reran during {label}")

    try:
        wait_until("initial run", lambda content, count:
                   READY in content and content.count(TASK_OUTPUT) == 1 and count == 1,
                   phase_timeout)
        quiet("pre-edit quiet interval", 1)
        edit_trigger(trigger, original)
        wait_until("source-edit rerun", lambda content, count:
                   RERUN in content and content.count(TASK_OUTPUT) == 2 and count == 2,
                   min(phase_timeout, rerun_timeout))
        quiet("post-edit quiet interval", 2)
        os.write(master, b"\x03")
        deadline = time.monotonic() + shutdown_timeout
        while status is None and time.monotonic() < deadline:
            poll()
        if status is None or not (
            os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGINT
            or os.WIFEXITED(status) and os.WEXITSTATUS(status) == 130
        ):
            raise WatchFailure("watch process did not stop after Ctrl+C")
        # The direct watcher may exit 130 while a task or helper it launched
        # remains in its PTY process group. Give ordinary shutdown a moment,
        # then refuse to claim Ctrl+C cleaned up a surviving child.
        deadline = time.monotonic() + 0.5
        while group_exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if group_exists():
            raise WatchFailure("watch subprocesses remained after Ctrl+C")
        # waitpid may report exit while the PTY still holds several reads of output.
        while True:
            previous = len(output)
            poll()
            if len(output) == previous:
                break
        if (marker_count(marker) != 2 or output.count(RERUN) != 1
                or output.count(TASK_OUTPUT) != 2 or output.splitlines().count(TASK_OUTPUT) != 2):
            raise WatchFailure("watch task changed during shutdown")
        with receipt.open("x", encoding="utf-8") as evidence:
            evidence.write(json.dumps({
                "schema_version": 1,
                "initial_runs": 1,
                "runs_after_edit": 2,
                "readiness_seen": True,
                "rerun_seen": True,
                "ctrl_c_stopped": True,
            }, sort_keys=True) + "\n")
        sys.stdout.buffer.write(output)
        return 0
    except WatchFailure:
        sys.stderr.buffer.write(output[-8192:])
        raise
    finally:
        if status is None or group_exists():
            try:
                os.killpg(child, signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                if status is None:
                    pid, observed = os.waitpid(child, os.WNOHANG)
                    if pid:
                        status = observed
                if status is not None and not group_exists():
                    break
                time.sleep(0.05)
            if group_exists():
                try:
                    os.killpg(child, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if status is None:
                os.waitpid(child, 0)
        os.close(master)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--phase-timeout", type=float, default=20.0)
    parser.add_argument("--quiet-seconds", type=float, default=8.0)
    parser.add_argument("--shutdown-timeout", type=float, default=5.0)
    parser.add_argument("--rerun-timeout", type=float, default=4.0)
    args = parser.parse_args()
    durations = (args.phase_timeout, args.quiet_seconds, args.shutdown_timeout, args.rerun_timeout)
    if not all(math.isfinite(seconds) and seconds > 0 for seconds in durations):
        parser.error("timeouts must be finite and positive")
    try:
        return run(args.binary, args.fixture, args.phase_timeout,
                   args.quiet_seconds, args.shutdown_timeout, args.rerun_timeout)
    except (WatchFailure, OSError, UnicodeError) as error:
        print(f"assertion failed: run --watch: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
