#!/usr/bin/env python
"""Diagnostic: reproduce the "real kicad zombie after pkill -x kicad"
incident (2026-08-23) by doing a real mutating commit — exactly like
repeat_first_write_crash.py's try_commit_once() — before sending SIGTERM,
then sampling the process tree to see which process lingers and why.

Not production code. Run: .venv/bin/python diagnostics/repro_zombie_with_commit.py
"""
import subprocess
import sys
import time
from pathlib import Path

import psutil

APPIMAGE = Path.home() / ".local/bin/kicad-testing-10.0.6.rc2-x86_64.AppImage"
PROJECT = "/home/yevstigneyevda/Projects/KiCad/Tests/Power/Power.kicad_pro"
OUT = Path("diagnostics") / f"zombie_commit_repro_{time.strftime('%H%M%S')}.log"


def log(msg):
    line = f"{time.strftime('%H:%M:%S.%3N')} {msg}"
    print(line, flush=True)
    with OUT.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def snap(label):
    log(f"--- snapshot {label} ---")
    for p in psutil.process_iter(["pid", "ppid", "status", "name", "cmdline"]):
        name = p.info["name"] or ""
        cmd = " ".join(p.info["cmdline"] or [])
        if "kicad" in name.lower() or "dwarfs" in name.lower() or "AppRun" in cmd:
            log(f"  pid={p.info['pid']} ppid={p.info['ppid']} state={p.info['status']} "
                f"comm={name} args={cmd[:150]}")
    for line in subprocess.run(["mount"], capture_output=True, text=True).stdout.splitlines():
        if "mount_kicad" in line:
            log(f"  MOUNT: {line}")


def kicadish_pids():
    return [p.pid for p in psutil.process_iter(["name"])
            if "kicad" in (p.info["name"] or "").lower()]


def wait_for_kicad_binary(timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for p in psutil.process_iter(["name"]):
            if p.info["name"] == "kicad":
                return p.pid
        time.sleep(0.5)
    return None


def do_commit(timeout=45):
    import kipy
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            k = kipy.KiCad(timeout_ms=3000)
            k.ping()
            board = k.get_board()
            fps = list(board.get_footprints())
            if not fps:
                return "no-footprints"
            fp = fps[0]
            commit = board.begin_commit()
            board.update_items([fp])
            board.push_commit(commit, "repro_zombie: no-op")
            return "ok"
        except Exception as e:
            log(f"    commit attempt: {type(e).__name__}: {e}")
            time.sleep(1.0)
    return "timeout"


def main():
    OUT.parent.mkdir(exist_ok=True)
    if OUT.exists():
        OUT.unlink()
    log(f"=== log: {OUT} ===")

    log("launching AppImage")
    subprocess.Popen([str(APPIMAGE), PROJECT],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    kpid = wait_for_kicad_binary()
    if not kpid:
        log("ERROR: kicad binary never came up in 60s")
        return 1
    log(f"kicad binary pid={kpid}")
    snap("after-launch")

    log("=== doing a real no-op commit ===")
    log(f"commit result: {do_commit()}")
    snap("after-commit")

    log("=== sending pkill -x kicad (SIGTERM) ===")
    rc = subprocess.run(["pkill", "-x", "kicad"]).returncode
    log(f"pkill rc={rc}")

    for i in range(1, 46):
        time.sleep(1)
        pids = kicadish_pids()
        log(f"t={i}s kicad-ish pids={pids}")
        if i % 2 == 1:
            snap(f"t={i}s")
        if not pids:
            log(f"=== all kicad-ish processes gone after {i}s ===")
            break
    else:
        log("=== STILL kicad-ish processes alive after 45s ===")

    # Dump details of whatever is still alive.
    for pid in kicadish_pids():
        log(f"--- lingering pid {pid} comm={(Path(f'/proc/{pid}/comm').read_text().strip() if Path(f'/proc/{pid}/comm').exists() else '?')} ---")
        try:
            status = Path(f"/proc/{pid}/status").read_text()
            for line in status.splitlines():
                if line.startswith(("State:", "SigIgn:", "SigCgt:", "SigBlk:", "SigPnd:")):
                    log(f"  {line}")
            log(f"  wchan: {Path(f'/proc/{pid}/wchan').read_text().strip()}")
        except Exception as e:
            log(f"  /proc dump failed: {e}")

    # Cleanup.
    log("=== cleanup (SIGKILL leftovers + unmount) ===")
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
