from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wsl_storage import GB, GIB, admit, measure_target, volume_id
import wsl_storage


class StorageAdmissionTests(unittest.TestCase):
    def check(self, **changes):
        measurements = dict(guest_used=40*GB, guest_free=15*GIB, host_free=28*GIB,
                            vhd_logical=100*GB-8*GIB, vhd_allocated=40*GB, growth=8*GIB)
        return admit(**(measurements | changes))

    def test_exact_boundaries_are_admitted(self):
        self.assertEqual(self.check(), [])

    def test_each_budget_is_independently_enforced(self):
        for changes, reason in [
            (dict(guest_free=8*GIB-1), "guest free space"),
            (dict(host_free=28*GIB-1), "host reserve"),
            (dict(vhd_logical=100*GB-8*GIB+1), "VHD operating budget"),
            (dict(vhd_allocated=100*GB-8*GIB+1), "VHD operating budget"),
            (dict(guest_used=100*GB-8*GIB+1), "guest operating budget"),
        ]:
            with self.subTest(reason=reason):
                self.assertIn(reason, self.check(**changes))

    def test_negative_measurements_and_zero_estimate_are_invalid(self):
        for changes in [dict(guest_free=-1), dict(growth=0), dict(vhd_allocated=-1)]:
            with self.assertRaises(ValueError):
                self.check(**changes)

    def test_cli_requires_explicit_build_target(self):
        result = subprocess.run([sys.executable, wsl_storage.__file__, "Distro", "--growth-gib", "1"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--target", result.stderr)

    def run_cli(self, device=10, read_only=False, guest_used=1):
        target = dict(root_device=10, target_device=device, read_only=read_only,
                      guest_used=guest_used, guest_free=4*GIB)
        with (patch.object(sys, "argv", ["guard", "Distro", "--growth-gib", "1", "--target", "/mnt/data"]),
              patch.object(sys, "platform", "win32"),
              patch.object(wsl_storage, "registered_vhd", return_value=Path(__file__)),
              patch.object(wsl_storage, "volume_id", return_value="volume-c"),
              patch.object(wsl_storage, "allocated", return_value=GB),
              patch.object(wsl_storage.shutil, "disk_usage", return_value=SimpleNamespace(free=50*GIB)),
              patch.object(wsl_storage, "measure_target", return_value=target),
              redirect_stdout(StringIO()) as output):
            status = wsl_storage.main()
        return status, json.loads(output.getvalue())

    def check_cli_refusal(self, device, read_only, reason):
        status, receipt = self.run_cli(device, read_only)
        self.assertEqual(status, 1)
        self.assertIn(reason, receipt["refusals"])

    def test_forecast_exposes_advisory_thresholds_before_a_build(self):
        for projected, above_target, investigate in (
            (70*GB, False, False), (70*GB+1, True, False),
            (80*GB-1, True, False), (80*GB, True, True),
        ):
            with self.subTest(projected=projected):
                status, receipt = self.run_cli(guest_used=projected-GIB)
                self.assertEqual(status, 0)
                self.assertEqual(receipt["investigate_usage"], investigate)
                self.assertEqual(receipt["projected_guest_used_bytes"], projected)
                self.assertEqual(receipt["above_usage_target"], above_target)

    def test_cli_refuses_nonroot_filesystem_even_when_all_budgets_fit(self):
        self.check_cli_refusal(20, False, "target is outside the distro root filesystem")

    def test_cli_refuses_read_only_mount_on_distro_root_device(self):
        self.check_cli_refusal(10, True, "target filesystem is read-only")

    @unittest.skipUnless(sys.platform == "linux", "uses Linux filesystem measurements")
    def test_target_with_missing_components_uses_resolved_existing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            alias = directory / "build link"
            alias.symlink_to(directory, target_is_directory=True)
            target = alias / "new" / "target"
            result = measure_target(str(target), [])
            self.assertEqual(result["resolved_target"], str(directory.resolve() / "new/target"))
            self.assertEqual(result["measured_at"], str(directory.resolve()))
            self.assertFalse(result["read_only"])
            self.assertEqual(result["target_device"], os.stat(directory).st_dev)
            self.assertEqual(result["root_device"], os.stat("/").st_dev)

    @unittest.skipUnless(sys.platform == "linux", "uses Linux filesystem measurements")
    def test_foreign_mount_reports_its_own_device_and_free_space(self):
        if not Path("/dev/shm").is_dir() or os.stat("/dev/shm").st_dev == os.stat("/").st_dev:
            self.skipTest("requires separate shm filesystem")
        result = measure_target("/dev/shm/future/build", [])
        self.assertNotEqual(result["root_device"], result["target_device"])
        fs = os.statvfs("/dev/shm")
        self.assertLessEqual(result["guest_free"], fs.f_blocks * fs.f_frsize)

    @unittest.skipUnless(sys.platform == "win32", "uses the Windows volume API")
    def test_extended_paths_identify_the_same_windows_volume(self):
        source = Path(__file__).resolve()
        self.assertEqual(volume_id(source), volume_id(Path("\\\\?\\" + str(source))))
