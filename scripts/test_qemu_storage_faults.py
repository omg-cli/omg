import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("storage_faults", ROOT / "scripts/qemu-storage-faults.py")
FAULTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAULTS)


class ExportIntegrityTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.output = Path(directory) / "export.json"
        self.valid = b'{"scope":"local","local":{},"exported_at":"2026-12-12T00:00:00Z"}'
        self.output.write_bytes(self.valid)
        self.output.chmod(0o600)

    def test_successful_recovery_requires_a_local_export(self):
        for content in (b'{"truncated":', b'null', b'[]', b'{}', b'{"scope":"local","local":[]}',
                        self.valid.replace(b'"local"', b'"remote"', 1),
                        self.valid.replace(b'{}', b'{"bad":NaN}'), b'\xff', b'[' * 2000 + b']' * 2000):
            with self.subTest(content=content[:64]):
                self.output.write_bytes(content)
                with self.assertRaisesRegex(FAULTS.ProductFailure, "invalid"):
                    FAULTS.read_export(self.output, "recovery")

    def test_lost_previous_export_and_missing_recovery_are_product_failures(self):
        self.output.unlink()
        for phase in ("fsync-eio", "recovery"):
            with self.subTest(phase=phase), self.assertRaisesRegex(FAULTS.ProductFailure, phase):
                FAULTS.read_export(self.output, phase)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions and special files required")
    def test_export_bytes_and_permissions_checked_on_a_regular_file(self):
        self.assertEqual(FAULTS.read_export(self.output, "recovery"), self.valid)
        self.output.chmod(0o644)
        with self.assertRaisesRegex(FAULTS.ProductFailure, "private"):
            FAULTS.read_export(self.output, "readonly")
        link = self.output.with_suffix(".link")
        link.symlink_to(self.output)
        pipe = self.output.with_suffix(".pipe")
        os.mkfifo(pipe)
        with patch.object(FAULTS.os, "open", side_effect=AssertionError("unexpected open")):
            for candidate in (link, pipe, self.output.parent):
                with self.subTest(path=candidate), self.assertRaises(FAULTS.ProductFailure):
                    FAULTS.read_export(candidate, "fsync-kill")

    def test_unrelated_io_failure_remains_a_harness_error(self):
        with patch.object(Path, "lstat", side_effect=OSError("test IO failure")):
            with self.assertRaisesRegex(OSError, "test IO failure"):
                FAULTS.read_export(self.output, "recovery")


class StorageCleanupTests(unittest.TestCase):
    def setUp(self):
        self.target = Mock(spec=Path)
        self.target.__str__ = Mock(return_value="/guest/volume")
        self.bare = Mock(st_dev=1, st_ino=5)
        self.mounted = Mock(st_dev=2, st_ino=1)
        self.command = self.enterContext(patch.object(FAULTS, "command"))
        self.remove = self.enterContext(patch.object(FAULTS.shutil, "rmtree"))

    def test_unmount_then_remove_empty_mountpoint_before_tree(self):
        events = Mock()
        events.attach_mock(self.command, "command")
        events.attach_mock(self.target.rmdir, "rmdir")
        events.attach_mock(self.remove, "remove")
        self.target.lstat.side_effect = [self.mounted, self.bare]
        FAULTS.cleanup_volume(self.target, self.bare, self.mounted)
        self.assertEqual([op[0] for op in events.mock_calls], ["command", "rmdir", "remove"])
        self.command.assert_called_once_with(["umount", "/guest/volume"])
        self.remove.assert_called_once_with(self.target.parent)

    def test_unmount_reported_failure_after_detach_is_not_silenced(self):
        self.target.lstat.side_effect = [self.mounted, self.bare]
        self.command.side_effect = subprocess.CalledProcessError(1, ["umount"])
        with self.assertRaises(subprocess.CalledProcessError):
            FAULTS.cleanup_volume(self.target, self.bare, self.mounted)
        self.target.rmdir.assert_called_once_with()
        self.remove.assert_called_once_with(self.target.parent)

    def test_still_mounted_on_timeout_preserves_workspace(self):
        self.target.lstat.return_value = self.mounted
        self.command.side_effect = subprocess.TimeoutExpired(["umount"], 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            FAULTS.cleanup_volume(self.target, self.bare, self.mounted)
        self.target.rmdir.assert_not_called()
        self.remove.assert_not_called()

    def test_successful_exit_without_detach_does_not_authorize_removal(self):
        self.target.lstat.return_value = self.mounted
        with self.assertRaisesRegex(ValueError, "still mounted"):
            FAULTS.cleanup_volume(self.target, self.bare, self.mounted)
        self.command.assert_called_once_with(["umount", "/guest/volume"])
        self.target.rmdir.assert_not_called()
        self.remove.assert_not_called()

    def test_unmounted_setup_failure_cleans_only_the_workspace(self):
        self.target.lstat.return_value = self.bare
        FAULTS.cleanup_volume(self.target, self.bare, None)
        self.command.assert_not_called()
        self.target.rmdir.assert_called_once_with()
        self.remove.assert_called_once_with(self.target.parent)

    def test_mount_setup_unknown_or_volume_replaced_never_unmounts_or_walks(self):
        self.target.lstat.return_value = Mock(st_dev=3, st_ino=1)
        for volume in (None, self.mounted):
            with self.subTest(volume=volume), self.assertRaises(ValueError):
                FAULTS.cleanup_volume(self.target, self.bare, volume)
        self.command.assert_not_called()
        self.target.rmdir.assert_not_called()
        self.remove.assert_not_called()

    def test_busy_mountpoint_prevents_recursive_removal_after_stat(self):
        self.target.lstat.return_value = self.bare
        self.target.rmdir.side_effect = OSError("busy")
        with self.assertRaisesRegex(OSError, "busy"):
            FAULTS.cleanup_volume(self.target, self.bare, None)
        self.command.assert_not_called()
        self.remove.assert_not_called()


class StorageFaultTests(unittest.TestCase):
    def setUp(self):
        self.receipt = dict(schema_version=1, scope="privacy-export-atomic-write", complete=True, cases=[
            dict(id=identity, fault_observed=True, prior_preserved=True, recovered=True)
            for identity in ("enospc", "readonly", "fsync-eio", "fsync-kill")])

    def test_complete_fault_proof_is_admitted(self):
        FAULTS.validate_receipt(self.receipt)

    def receipt_cli(self, path):
        return subprocess.run([sys.executable, "-B", SPEC.origin, "--receipt", str(path)],
                              capture_output=True, text=True, timeout=5, check=False)

    def assert_rejected(self, path):
        result = self.receipt_cli(path)
        self.assertEqual(result.returncode, 120, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.startswith("HARNESS_ERROR:"), result.stderr)

    def test_receipt_prints_only_verified_fields_at_size_limit(self):
        extended = copy.deepcopy(self.receipt)
        extended["note"] = "extra detail"
        extended["cases"][1]["debug"] = "additional data"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            exact = json.dumps(extended).encode().ljust(65536)
            path.write_bytes(exact)
            result = self.receipt_cli(path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), self.receipt)
            self.assertEqual(result.stderr, "")
            path.write_bytes(exact + b" ")
            self.assert_rejected(path)

    def test_malformed_receipts_exit_as_harness_errors(self):
        valid = json.dumps(self.receipt)
        invalid = (valid.replace('"schema_version": 1', '"schema_version": true'),
                   valid.replace('"schema_version": 1', '"schema_version": 1.0'),
                   valid.replace('"enospc"', '[]'),
                   valid.replace('"complete": true', '"complete": false, "complete": true'),
                   valid.replace('"enospc"', '"absent", "id": "enospc"'),
                   valid.replace('"complete": true', '"complete": true, "value": NaN'),
                   "[" * 2000 + "]" * 2000)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            for payload in invalid:
                with self.subTest(payload=payload[:96]):
                    path.write_text(payload, encoding="utf-8")
                    self.assert_rejected(path)

    @unittest.skipUnless(os.name == "posix", "POSIX file types required")
    def test_receipt_rejects_symlink_and_fifo_without_waiting_for_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_text(json.dumps(self.receipt), encoding="utf-8")
            link = path.with_suffix(".link")
            link.symlink_to(path)
            self.assert_rejected(link)
            pipe = path.with_suffix(".pipe")
            os.mkfifo(pipe)
            self.assert_rejected(pipe)

    def test_missing_duplicate_or_unproven_fault_fails(self):
        for field in ("fault_observed", "prior_preserved", "recovered"):
            value = copy.deepcopy(self.receipt)
            value["cases"][0][field] = False
            with self.assertRaises(ValueError):
                FAULTS.validate_receipt(value)
        for rows in (self.receipt["cases"][:3], [self.receipt["cases"][0]] * 4):
            with self.assertRaises(ValueError):
                FAULTS.validate_receipt(dict(self.receipt, cases=rows))


if __name__ == "__main__":
    unittest.main()
