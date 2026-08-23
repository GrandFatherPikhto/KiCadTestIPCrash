#!/usr/bin/env python
"""Diagnostic: does a fast relaunch (right after `pkill -x kicad`) collide
with the previous instance's deterministic dwarfs mount path? Mimics the
harness timing if _list_kicad_pids() stopped waiting on the AppImage runtime.
Not production code."""
import subprocess
import sys
import time
from pathlib import Path

import psutil

APPIMAGE = str(Path.home() / ".local/bin/kicad-testing-10.0.6.rc2-x86_64.AppImage")
PROJECT = "/home/yevstigneyevda/Projects/KiCad/Tests/Power/Power.kicad_pro"


def snap(label):
    print(f"--- {label} ---", flush=True)
    for line in subprocess.run(["mount"], capture_output=True, text=True).stdout.splitlines():
        if "mount_kicad" in line:
            print(f"  MOUNT: {line}", flush=True)
    for p in psutil.process_iter(["name", "cmdline"]):
        n = p.info["name"] or ""
        c = " ".join(p.info["cmdline"] or [])
        if "kicad" in n.lower() or "dwarfs" in n.lower():
            print(f"  pid={p.pid} comm={n} args={c[:100]}", flush=True)


def launch():
    subprocess.Popen([APPIMAGE, PROJECT], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_binary(timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        for p in psutil.process_iter(["name"]):
            if p.info["name"] == "kicad":
                return p.pid
        time.sleep(0.3)
    return None


def main():
    print("launch #1", flush=True)
    launch()
    p1 = wait_binary()
    print(f"kicad#1 binary pid={p1}", flush=True)
    time.sleep(3)

    print("pkill -x kicad", flush=True)
    subprocess.run(["pkill", "-x", "kicad"])
    time.sleep(1)  # minimal gap, like a fixed harness would have

    snap("1s after pkill, before relaunch")

    print("launch #2", flush=True)
    launch()
    p2 = wait_binary()
    print(f"kicad#2 binary pid={p2}", flush=True)
    time.sleep(4)

    snap("after kicad#2 is up")

    # cleanup
    subprocess.run(["pkill", "-9", "-x", "kicad"])
    subprocess.run(["pkill", "-9", "-f", "mount_kicad"])
    time.sleep(1)
    for line in subprocess.run(["mount"], capture_output=True, text=True).stdout.splitlines():
        if "mount_kicad" in line:
            m = line.split()[2] if len(line.split()) > 2 else None
            if m:
                subprocess.run(["fusermount", "-u", m])
    return 0


if __name__ == "__main__":
    sys.exit(main())
