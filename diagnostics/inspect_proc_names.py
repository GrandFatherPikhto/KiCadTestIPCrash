#!/usr/bin/env python
"""Diagnostic: compare /proc/<pid>/comm, `ps -o comm=`, and psutil.Process(...).name()
for every kicad-ish process of a freshly launched AppImage, and record the
FUSE mount path + the AppImage inode/dev to check whether the mount path is
deterministic. Not production code."""
import subprocess
import sys
import time
from pathlib import Path

import psutil

APPIMAGE = Path.home() / ".local/bin/kicad-testing-10.0.6.rc2-x86_64.AppImage"
PROJECT = "/home/yevstigneyevda/Projects/KiCad/Tests/Power/Power.kicad_pro"


def main():
    st = APPIMAGE.stat()
    print(f"AppImage dev={st.st_dev} ino={st.st_ino}")

    subprocess.Popen([str(APPIMAGE), PROJECT],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)

    for p in psutil.process_iter(["name", "cmdline"]):
        name = p.info["name"] or ""
        cmd = " ".join(p.info["cmdline"] or [])
        if "kicad" in name.lower() or "dwarfs" in name.lower():
            pid = p.pid
            comm = Path(f"/proc/{pid}/comm").read_text().strip() if Path(f"/proc/{pid}/comm").exists() else "?"
            ps_comm = subprocess.run(["ps", "-o", "comm=", "-p", str(pid)],
                                     capture_output=True, text=True).stdout.strip()
            print(f"pid={pid} psutil_name={name!r} /proc/comm={comm!r} ps_comm={ps_comm!r}")
            print(f"      cmdline={cmd[:140]}")

    for line in subprocess.run(["mount"], capture_output=True, text=True).stdout.splitlines():
        if "mount_kicad" in line:
            print(f"MOUNT: {line}")

    # cleanup
    subprocess.run(["pkill", "-9", "-x", "kicad"])
    subprocess.run(["pkill", "-9", "-f", "mount_kicad"])
    for line in subprocess.run(["mount"], capture_output=True, text=True).stdout.splitlines():
        if "mount_kicad" in line:
            m = line.split()[2] if len(line.split()) > 2 else None
            if m:
                subprocess.run(["fusermount", "-u", m])
    return 0


if __name__ == "__main__":
    sys.exit(main())
