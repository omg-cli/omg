"""Measure the filesystem that will hold a WSL build target."""
import json
import os
from pathlib import Path
import stat
import sys


def snapshot(target):
    resolved = Path(target).resolve(strict=False)
    ancestor = resolved
    while True:
        try:
            info = ancestor.stat()
            break
        except FileNotFoundError:
            ancestor = ancestor.parent
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"target ancestor is not a directory: {ancestor}")
    usage = os.statvfs(ancestor)
    return dict(resolved_target=str(resolved), measured_at=str(ancestor),
                read_only=bool(usage.f_flag & os.ST_RDONLY),
                root_device=os.stat("/").st_dev, target_device=info.st_dev,
                guest_used=(usage.f_blocks - usage.f_bfree) * usage.f_frsize,
                guest_free=usage.f_bavail * usage.f_frsize)


if __name__ == "__main__":
    print(json.dumps(snapshot(sys.argv[1])))
