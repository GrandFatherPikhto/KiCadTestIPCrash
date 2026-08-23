#!.venv/bin/python
"""
analyze_kicad_crash.py — the Linux counterpart of Hunt-Proc (see README's
toolkit table): turns a raw core dump into a readable text report (verdict
line + full backtrace), the same job Hunt-Proc's cdb pipeline does for
Windows minidumps.

Two things Windows doesn't need that Linux does, both handled here:

1. Debug symbols are looked up via a build-id tree (see
   install_kicad_debug_symbols.py) rather than a symbol server — kicad's
   AppImage binaries are stripped, and the matching *-dbgsym.tar.zst has to
   be fetched and installed by hand first.
2. The AppImage mounts itself at a fresh random path
   (/tmp/.mount_XXXXXXXX) every run, and that mount is gone by the time
   anyone gets around to analyzing the crash. gdb needs a *live* path to
   read the crashed binary's code from, so this script re-mounts a fresh
   copy of the exact same AppImage file and tells gdb to transparently
   substitute the old (recorded-in-the-core, now-gone) mount path for the
   new (live) one via `set substitute-path`. Debug symbols themselves don't
   need this — they're matched by build-id, not by path.

Prerequisite one-time setup (root + a downloaded symbol archive) is NOT
done here on purpose — see techdocs/me/gdb_linux_crash_howto.md.

Modes:
  --core <path>   Analyze one existing core file and exit (one-shot).
  (no --core)     Watch mode: polls the coredump directory for new *.core
                  files, waits for each to stop growing (a multi-GB core
                  takes time to write), then analyzes it. Runs until
                  Ctrl+C — meant to run alongside repeat_first_write_crash.py
                  the way Hunt-Proc runs alongside it on Windows.

Config (optional, from crash_config.yaml's linux: section, same file
repeat_first_write_crash.py reads):
  linux.coredump_dir  -- where core files land (default ~/coredumps; must
                          match the path baked into kernel.core_pattern,
                          see the howto)
  linux.debug_symbols -- version label to use under debug_root, e.g.
                          "10.0.6.rc2-x86_64" (as produced by
                          install_kicad_debug_symbols.py). Required to get
                          symbol names instead of bare addresses.
  linux.debug_root    -- default ~/.local/share/kicad-debug
  linux.report_dir    -- where text reports land (default: <coredump_dir>/reports).
                          --report-dir on the CLI overrides this.

Usage:
  python analyze_kicad_crash.py                        # watch mode
  python analyze_kicad_crash.py --core ~/coredumps/kicad.41849.123.core
  python analyze_kicad_crash.py --config other_crash_config.yaml
"""
import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import yaml

DEFAULT_CONFIG_PATH = "crash_config.yaml"
DEFAULT_COREDUMP_DIR = Path.home() / "coredumps"
DEFAULT_DEBUG_ROOT = Path.home() / ".local" / "share" / "kicad-debug"
# NT_FILE (the note listing every mapped file, including the AppImage's old
# mount path) lives in the core's PT_NOTE segment, which comes early in the
# file — scanning the first 200MB is enough even for a multi-GB core and
# avoids a slow full-file `strings` pass.
MOUNT_PREFIX_SCAN_BYTES = 200_000_000


def load_config(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {}
    with p.open(encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def find_old_mount_prefix(core: Path) -> str | None:
    """The core file records the absolute path of every mapped file at
    crash time, including the AppImage's now-gone mount directory
    (/tmp/.mount_XXXXXXXX). Grepping strings out of the note segment is far
    simpler than parsing NT_FILE by hand and good enough here."""
    with core.open("rb") as f:
        chunk = f.read(MOUNT_PREFIX_SCAN_BYTES)
    m = re.search(rb"/tmp/\.mount_[A-Za-z0-9]+", chunk)
    return m.group(0).decode() if m else None


def mount_appimage(appimage: Path) -> tuple[str, subprocess.Popen]:
    """Mounts a *fresh* copy of the AppImage (read-only, FUSE) purely so
    gdb has a live path to read the crashed binary's code from — this
    process's mount path will differ from the one recorded in the core;
    that's fine, substitute-path bridges the two.

    Caller must call unmount_appimage(mount_path) when done — terminating
    the returned process is NOT enough by itself. Confirmed 2026-08-23: this
    KiCad AppImage runs on dwarfs (not squashfs), which forks a detached,
    independent FUSE server process to actually hold the mount; killing the
    `--appimage-mount` launcher leaves that server (and the mount) alive."""
    proc = subprocess.Popen(
        [str(appimage), "--appimage-mount"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    mount_path = proc.stdout.readline().strip()
    if not mount_path:
        proc.terminate()
        sys.exit(f"[error] {appimage} --appimage-mount produced no mount path")
    return mount_path, proc


def unmount_appimage(mount_path: str, proc: subprocess.Popen):
    subprocess.run(["fusermount", "-u", mount_path], capture_output=True)
    proc.terminate()
    proc.wait(timeout=10)


def run_gdb(core: Path, debug_dir: Path | None, substitute: tuple[str, str] | None) -> str:
    cmd = ["gdb", "-batch", "-iex", "set pagination off"]
    if debug_dir:
        cmd += ["-iex", f"set debug-file-directory {debug_dir}:/usr/lib/debug"]
    if substitute:
        old, new = substitute
        cmd += ["-iex", f"set substitute-path {old} {new}"]
    cmd += ["-ex", f"core-file {core}", "-ex", "bt full"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    return result.stdout + result.stderr


def extract_verdict(gdb_output: str) -> str:
    """Pulls the signal line ("Program terminated with signal SIGSEGV...")
    and the first #0 frame out of gdb's output — the same kind of one-line
    summary Hunt-Proc prints (FAILURE_BUCKET_ID + top frame), just derived
    from `bt full` instead of `!analyze -v`."""
    signal_line = next((l for l in gdb_output.splitlines() if l.startswith("Program terminated")), "")
    frame0 = next((l for l in gdb_output.splitlines() if l.strip().startswith("#0")), "")
    return f"{signal_line}\n{frame0}".strip() or "(could not extract a verdict — see full backtrace below)"


def analyze_one(core: Path, config: dict, report_dir: Path):
    print(f"=== analyzing {core.name} ===")
    linux_cfg = config.get("linux", {})

    debug_root = Path(linux_cfg.get("debug_root", str(DEFAULT_DEBUG_ROOT))).expanduser()
    version = linux_cfg.get("debug_symbols")
    debug_dir = (debug_root / version) if version else None
    if not debug_dir:
        print("  [warning] linux.debug_symbols not set in config — backtrace will have "
              "bare addresses, not function names. See techdocs/me/gdb_linux_crash_howto.md")
    elif not debug_dir.exists():
        print(f"  [warning] {debug_dir} does not exist — run install_kicad_debug_symbols.py first")
        debug_dir = None

    kicad_exe = linux_cfg.get("kicad_exe")
    substitute = None
    mount_path = None
    mount_proc = None
    if kicad_exe and kicad_exe.endswith(".AppImage"):
        old_prefix = find_old_mount_prefix(core)
        if old_prefix:
            mount_path, mount_proc = mount_appimage(Path(kicad_exe).expanduser())
            substitute = (old_prefix, mount_path)
            print(f"  [mount] {old_prefix} -> {mount_path}")
        else:
            print("  [warning] could not find the AppImage's old mount path inside the "
                  "core — code/frames from it may show as ?? in the backtrace")

    try:
        gdb_output = run_gdb(core, debug_dir, substitute)
    finally:
        if mount_proc:
            unmount_appimage(mount_path, mount_proc)

    verdict = extract_verdict(gdb_output)
    print(f"  -> {verdict}")

    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{core.stem}.txt"
    report_path.write_text(
        f"core: {core}\n"
        f"kicad_exe: {kicad_exe}\n"
        f"debug symbols: {debug_dir or '(none)'}\n"
        f"mount substitute: {substitute or '(none)'}\n"
        f"\nVERDICT:\n{verdict}\n"
        f"\nFULL BACKTRACE:\n{gdb_output}\n",
        encoding="utf-8",
    )
    print(f"  [report] {report_path}")
    return report_path


def watch(coredump_dir: Path, config: dict, report_dir: Path, poll_s: float = 3.0):
    print(f"Watching {coredump_dir} for new *.core files (Ctrl+C to stop)...")
    # This tool's filename contains "kicad", so both `ps ax | grep kicad` and
    # any naive substring-based PID scan can mistake it for a KiCad process —
    # exactly what happened 2026-08-23, when the operator manually killed the
    # watcher with `kill -9` (see techdocs/deepseek). Print our own PID so it
    # can be told apart and is not killed as a "stray kicad".
    print(f"  [pid] watcher PID is {os.getpid()} — a Python tool, not KiCad; do not kill it")
    seen = {p for p in coredump_dir.glob("*.core")} if coredump_dir.exists() else set()
    pending_sizes: dict[Path, int] = {}
    while True:
        time.sleep(poll_s)
        coredump_dir.mkdir(parents=True, exist_ok=True)
        for core in coredump_dir.glob("*.core"):
            if core in seen:
                continue
            size = core.stat().st_size
            # A core is still being written for a while after it first
            # appears (live evidence on Windows: 45-90s for a 4GB dump, see
            # README problem #3) — only analyze once its size stops
            # changing between two polls, not the instant it shows up.
            if pending_sizes.get(core) == size:
                seen.add(core)
                del pending_sizes[core]
                analyze_one(core, config, report_dir)
            else:
                pending_sizes[core] = size


def main():
    ap = argparse.ArgumentParser(description="Analyze KiCad Linux core dumps into text reports")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH,
                     help=f"Path to the YAML config (default: {DEFAULT_CONFIG_PATH})")
    ap.add_argument("--core", default=None, help="Analyze one existing core file and exit")
    ap.add_argument("--report-dir", default=None,
                     help="Where to write text reports (default: alongside the coredump dir)")
    args = ap.parse_args()

    config = load_config(args.config)
    linux_cfg = config.get("linux", {})
    coredump_dir = Path(linux_cfg.get("coredump_dir", str(DEFAULT_COREDUMP_DIR))).expanduser()
    if args.report_dir:
        report_dir = Path(args.report_dir).expanduser()
    elif linux_cfg.get("report_dir"):
        report_dir = Path(linux_cfg["report_dir"]).expanduser()
    else:
        report_dir = coredump_dir / "reports"

    if args.core:
        analyze_one(Path(args.core).expanduser(), config, report_dir)
    else:
        watch(coredump_dir, config, report_dir)


if __name__ == "__main__":
    main()
