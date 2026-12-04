"""Budget growth on the WSL build target and its Windows backing volume.

Both guest usage and the larger of VHD logical file size and physical allocation
must stay within 100 decimal GB after growth. C: must retain 20 GiB free.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from windows_storage import allocated, volume_id

GB = 10**9
GIB = 2**30


def admit(*, guest_used, guest_free, host_free, vhd_logical, vhd_allocated, growth):
    if growth <= 0 or min(guest_used, guest_free, host_free, vhd_logical, vhd_allocated) < 0:
        raise ValueError("positive growth and nonnegative measurements required")
    failures = []
    if guest_free < growth:
        failures.append("guest free space")
    if host_free < 20 * GIB + growth:
        failures.append("host reserve")
    if max(vhd_logical, vhd_allocated) + growth > 100 * GB:
        failures.append("VHD operating budget")
    if guest_used + growth > 100 * GB:
        failures.append("guest operating budget")
    return failures


def measure_target(target, launcher):
    if not target.startswith("/"):
        raise ValueError("build target must be an absolute guest path")
    # Read the probe from stdin so WSL argument quoting cannot reinterpret paths.
    probe = Path(__file__).with_name("wsl_storage_guest.py").read_bytes()
    result = subprocess.check_output([*launcher, "python3", "-", target], input=probe, timeout=30)
    return json.loads(result)


def registered_vhd(distro):
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Lxss") as root:
        for index in range(winreg.QueryInfoKey(root)[0]):
            with winreg.OpenKey(root, winreg.EnumKey(root, index)) as entry:
                if winreg.QueryValueEx(entry, "DistributionName")[0].casefold() != distro.casefold():
                    continue
                base = Path(os.path.expandvars(winreg.QueryValueEx(entry, "BasePath")[0]))
                try:
                    name = winreg.QueryValueEx(entry, "VhdFileName")[0]
                except FileNotFoundError:
                    name = "ext4.vhdx"
                return (base / name).resolve(strict=True)
    raise ValueError(f"unknown WSL distribution {distro!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distro")
    parser.add_argument("--target", required=True, help="absolute guest build target directory")
    parser.add_argument("--growth-gib", type=int, required=True)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("run from the Windows host that owns the WSL disk")
    vhd = registered_vhd(args.distro)
    backing_volume = volume_id(vhd)
    if backing_volume != volume_id(Path("C:/")):
        parser.error(f"{vhd} is outside the required C: volume")
    target = measure_target(args.target, ["wsl.exe", "-d", args.distro, "--exec"])
    used, free = target.pop("guest_used"), target.pop("guest_free")
    measured = dict(guest_used=used, guest_free=free, host_free=shutil.disk_usage(vhd.parent).free,
                    vhd_logical=vhd.stat().st_size, vhd_allocated=allocated(vhd), growth=args.growth_gib * GIB)
    failures = admit(**measured)
    if target["root_device"] != target["target_device"]:
        failures.append("target is outside the distro root filesystem")
    if target["read_only"]:
        failures.append("target filesystem is read-only")
    projected_used = used + measured["growth"]
    print(json.dumps(dict(distro=args.distro, vhd=str(vhd), volume=backing_volume, target=target, bytes=measured,
                          projected_guest_used_bytes=projected_used, above_usage_target=projected_used > 70 * GB,
                          investigate_usage=projected_used >= 80 * GB, refusals=failures)))
    return int(bool(failures))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
