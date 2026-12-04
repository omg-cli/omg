import os
from pathlib import Path
import sys
import tempfile
import unittest

from wsl_storage import GB, GIB, admit, measure_target, volume_id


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
