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
2. The AppImage mounts itself at a path that is gone by the time anyone
   gets around to analyzing the crash. gdb needs a *live* path to read the
   crashed binary's code from, so this script re-mounts a fresh copy of the
   exact same AppImage file and tells gdb to transparently substitute the
   old (recorded-in-the-core, now-gone) mount path for the new (live) one
   via `set substitute-path`. Debug symbols themselves don't need this —
   they're matched by build-id, not by path.
3. The testing AppImage is a static-pie/sharun build (no PT_INTERP), so gdb
   has no r_debug/link_map to read and cannot enumerate shared libraries on
   its own. This script therefore resolves frame addresses against
   `info proc mappings` (the core's NT_FILE note) and hand-loads each module
   via `add-symbol-file <file> -o <base>`.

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
  linux.analyze_log_file -- mirror progress output here (default: none —
                          terminal only). --log-file on the CLI overrides this.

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

_LOG_FILE: Path | None = None


def configure_file_logging(log_file: Path | None):
    """Mirror every progress message into a log file (in addition to the
    terminal). Never raises — a logging problem must not crash the watcher."""
    global _LOG_FILE
    _LOG_FILE = log_file
    if _LOG_FILE is not None:
        try:
            _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print(f"  [warning] cannot create log directory for {_LOG_FILE}: {e}")
            _LOG_FILE = None


def log(msg: str = ""):
    """Print to the terminal and append to the configured log file with a
    timestamp."""
    print(msg, flush=True)
    if _LOG_FILE is not None:
        try:
            with _LOG_FILE.open("a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
        except OSError:
            pass  # a logging failure must never break the watcher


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


# Inside the sharun AppImage mount, the real kicad binary lives here. Used as
# a readiness probe: the --appimage-mount launcher prints the mount path
# before the FUSE server (dwarfs) is guaranteed to actually serve reads —
# confirmed 2026-08-23, when the first core of a session got gdb's
# "add symbol table from file ..." line with no error yet no resolved symbols
# because the file was not readable yet.
MOUNT_READY_PROBE = "shared/bin/kicad"


def _probe_mount_ready(mount_path: str, probe_rel: str = MOUNT_READY_PROBE) -> bool:
    """True once <mount_path>/<probe_rel> is actually readable — i.e. the
    FUSE server is serving files, not merely that the mount path printed."""
    try:
        with (Path(mount_path) / probe_rel).open("rb") as f:
            f.read(4)  # ELF magic — cheap sanity read
        return True
    except OSError:
        return False


def _wait_mount_ready(mount_path: str, timeout_s: float = 10.0) -> bool:
    """Poll _probe_mount_ready until the mount serves files or timeout.
    Returns True if it became readable, False otherwise."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _probe_mount_ready(mount_path):
            return True
        time.sleep(0.1)
    return False


def mount_appimage(appimage: Path, timeout_s: float = 10.0) -> tuple[str, subprocess.Popen]:
    """Mounts a *fresh* copy of the AppImage (read-only, FUSE) purely so
    gdb has a live path to read the crashed binary's code from — this
    process's mount path will differ from the one recorded in the core;
    that's fine, substitute-path bridges the two.

    Waits until the mount actually serves files (the launcher prints the
    path a moment before the FUSE server is ready) before returning.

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
        log(f"[error] {appimage} --appimage-mount produced no mount path")
        sys.exit(1)
    if not _wait_mount_ready(mount_path, timeout_s):
        log(f"  [warning] mount {mount_path} did not become readable within "
            f"{timeout_s:.0f}s — symbols may fail to resolve")
    return mount_path, proc


def unmount_appimage(mount_path: str, proc: subprocess.Popen):
    subprocess.run(["fusermount", "-u", mount_path], capture_output=True, timeout=30)
    proc.terminate()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()


def _safe_unmount(mount_path: str, mount_proc: subprocess.Popen):
    """Best-effort unmount: a stuck unmount must not discard an already
    written report nor crash the watcher — log it and carry on, leaving any
    stale mount for manual cleanup (`fusermount -u <path>`)."""
    try:
        unmount_appimage(mount_path, mount_proc)
    except Exception as e:
        log(f"  [warning] could not unmount {mount_path}: {e} — "
            f"if the mount survives, clean it up manually: fusermount -u {mount_path}")


def _gdb_base_cmd(debug_dir: Path | None, substitute: tuple[str, str] | None) -> list[str]:
    cmd = ["gdb", "-batch", "-iex", "set pagination off"]
    if debug_dir:
        cmd += ["-iex", f"set debug-file-directory {debug_dir}:/usr/lib/debug"]
    if substitute:
        old, new = substitute
        cmd += ["-iex", f"set substitute-path {old} {new}"]
    return cmd


def run_gdb(core: Path, debug_dir: Path | None, substitute: tuple[str, str] | None) -> str:
    """One-pass backtrace for a normally linked binary, where gdb's SVR4
    solib machinery can resolve shared libraries on its own."""
    cmd = _gdb_base_cmd(debug_dir, substitute)
    cmd += ["-ex", f"core-file {core}", "-ex", "bt full"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    return result.stdout + result.stderr


def run_gdb_pass1(core: Path, debug_dir: Path | None, substitute: tuple[str, str] | None) -> str:
    """Pass 1 of the static-pie flow: raw `info proc mappings` + raw `bt`
    (no symbols yet), from which we learn the loaded files and the frame
    addresses to resolve."""
    cmd = _gdb_base_cmd(debug_dir, substitute)
    cmd += ["-ex", f"core-file {core}", "-ex", "info proc mappings", "-ex", "bt"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    return result.stdout + result.stderr


def run_gdb_symbolized(core: Path, debug_dir: Path | None, substitute: tuple[str, str] | None,
                       symbol_files: dict[str, int]) -> str:
    """Reload the core, hand-load symbols for each resolved module via
    `add-symbol-file <file> -o <base>`, then print `bt full`."""
    cmd = _gdb_base_cmd(debug_dir, substitute)
    cmd += ["-ex", f"core-file {core}"]
    for path, base in symbol_files.items():
        cmd += ["-ex", f"add-symbol-file {path} -o 0x{base:x}"]
    cmd += ["-ex", "bt full"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    return result.stdout + result.stderr


def parse_mappings(gdb_output: str) -> list[tuple[int, int, str]]:
    """Parse `info proc mappings` into (start, end, file) triples. Columns:
    start-addr, end-addr, size, offset, objfile."""
    mappings = []
    for line in gdb_output.splitlines():
        tokens = line.split()
        if len(tokens) < 5 or not tokens[0].startswith("0x") or not tokens[1].startswith("0x"):
            continue
        try:
            start = int(tokens[0], 16)
            end = int(tokens[1], 16)
        except ValueError:
            continue
        path = " ".join(tokens[4:]).strip()
        if start < end and path and not path.startswith("["):
            mappings.append((start, end, path))
    return mappings


def parse_unresolved_addresses(gdb_output: str) -> list[int]:
    """Extract addresses of frames gdb could not symbolize
    (`#N  0x... in ?? ()`) from a backtrace."""
    return [int(m.group(1), 16)
            for m in re.finditer(r"^#\d+\s+(0x[0-9a-fA-F]+)\s+in\s+\?\?",
                                 gdb_output, re.MULTILINE)]


def resolve_frame_files(addresses: list[int],
                        mappings: list[tuple[int, int, str]]) -> dict[str, int]:
    """Map each file that contains at least one frame address to its load
    base — the lowest start address among that file's mappings."""
    by_path: dict[str, list[tuple[int, int]]] = {}
    for start, end, path in mappings:
        by_path.setdefault(path, []).append((start, end))

    hits: dict[str, None] = {}
    for addr in addresses:
        if addr == 0:
            continue
        for path, segments in by_path.items():
            if any(start <= addr < end for start, end in segments):
                hits[path] = None
                break

    return {path: min(start for start, _ in by_path[path]) for path in hits}


def translate_path(path: str, old_prefix: str, new_prefix: str) -> str:
    """Rewrite a path recorded in the core under the now-gone old mount
    prefix to the freshly mounted AppImage path."""
    if path.startswith(old_prefix):
        return new_prefix + path[len(old_prefix):]
    return path


def analyze_core(core: Path, debug_dir: Path | None, substitute: tuple[str, str] | None,
                 max_symbol_passes: int = 2) -> tuple[str, dict[str, int]]:
    """Produce a symbolized gdb backtrace. For a normally linked binary this
    is a single pass. For the AppImage's static-pie/sharun build gdb's SVR4
    solib mechanism has no r_debug/link_map to read, so we resolve frame
    addresses against `info proc mappings` ourselves and hand-load each
    module via `add-symbol-file <file> -o <base>` — repeating once so that
    modules revealed only after the first symbols are loaded get their own
    add-symbol-file too."""
    if substitute is None:
        return run_gdb(core, debug_dir, None), {}

    old_prefix, new_prefix = substitute
    raw = run_gdb_pass1(core, debug_dir, substitute)
    mappings = parse_mappings(raw)
    addresses = parse_unresolved_addresses(raw)
    symbol_files: dict[str, int] = {}
    output = raw
    for _ in range(max_symbol_passes):
        files = resolve_frame_files(addresses, mappings)
        new_files: dict[str, int] = {}
        for path, base in files.items():
            live = translate_path(path, old_prefix, new_prefix)
            if live not in symbol_files and Path(live).exists():
                new_files[live] = base
        if not new_files:
            break
        symbol_files.update(new_files)
        output = run_gdb_symbolized(core, debug_dir, substitute, symbol_files)
        addresses = parse_unresolved_addresses(output)
    return output, symbol_files


def extract_verdict(gdb_output: str) -> str:
    """Pulls the signal line ("Program terminated with signal SIGSEGV...")
    and the #0 frame out of gdb's output — the same kind of one-line summary
    Hunt-Proc prints (FAILURE_BUCKET_ID + top frame), just derived from
    `bt full` instead of `!analyze -v`.

    The first "#0" line gdb prints is the raw core-load summary ("#0  0x...
    in ?? ()"), which appears BEFORE add-symbol-file runs; the symbolized #0
    frame comes later in the actual backtrace. Prefer the symbolized one."""
    lines = gdb_output.splitlines()
    signal_line = next((l for l in lines if l.startswith("Program terminated")), "")
    frame0 = next((l for l in lines if l.strip().startswith("#0") and "?? ()" not in l), "")
    if not frame0:
        frame0 = next((l for l in lines if l.strip().startswith("#0")), "")
    return f"{signal_line}\n{frame0}".strip() or "(could not extract a verdict — see full backtrace below)"


def analyze_one(core: Path, config: dict, report_dir: Path):
    log(f"=== analyzing {core.name} ===")
    linux_cfg = config.get("linux", {})

    debug_root = Path(linux_cfg.get("debug_root", str(DEFAULT_DEBUG_ROOT))).expanduser()
    version = linux_cfg.get("debug_symbols")
    debug_dir = (debug_root / version) if version else None
    if not debug_dir:
        log("  [warning] linux.debug_symbols not set in config — backtrace will have "
            "bare addresses, not function names. See techdocs/me/gdb_linux_crash_howto.md")
    elif not debug_dir.exists():
        log(f"  [warning] {debug_dir} does not exist — run install_kicad_debug_symbols.py first")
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
            log(f"  [mount] {old_prefix} -> {mount_path}")
        else:
            log("  [warning] could not find the AppImage's old mount path inside the "
                "core — code/frames from it may show as ?? in the backtrace")

    try:
        gdb_output, symbol_files = analyze_core(core, debug_dir, substitute)
    except Exception:
        if mount_proc:
            _safe_unmount(mount_path, mount_proc)
        raise

    verdict = extract_verdict(gdb_output)
    log(f"  -> {verdict}")
    if symbol_files:
        names = ", ".join(Path(p).name for p in symbol_files)
        log(f"  [symbols] add-symbol-file for {len(symbol_files)} module(s): {names}")

    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"{core.stem}.txt"
    report_path.write_text(
        f"core: {core}\n"
        f"kicad_exe: {kicad_exe}\n"
        f"debug symbols: {debug_dir or '(none)'}\n"
        f"mount substitute: {substitute or '(none)'}\n"
        f"symbol files (add-symbol-file): "
        f"{', '.join(f'{Path(p).name}@0x{b:x}' for p, b in symbol_files.items()) or '(none)'}\n"
        f"\nVERDICT:\n{verdict}\n"
        f"\nFULL BACKTRACE:\n{gdb_output}\n",
        encoding="utf-8",
    )
    log(f"  [report] {report_path}")

    # Unmount last, best-effort: an already-written report must survive a
    # stuck unmount, and a stuck unmount must not crash the watcher.
    if mount_proc:
        _safe_unmount(mount_path, mount_proc)

    return report_path


def watch(coredump_dir: Path, config: dict, report_dir: Path, poll_s: float = 3.0):
    log(f"Watching {coredump_dir} for new *.core files (Ctrl+C to stop)...")
    # This tool's filename contains "kicad", so both `ps ax | grep kicad` and
    # any naive substring-based PID scan can mistake it for a KiCad process —
    # exactly what happened 2026-08-23, when the operator manually killed the
    # watcher with `kill -9` (see techdocs/deepseek). Print our own PID so it
    # can be told apart and is not killed as a "stray kicad".
    log(f"  [pid] watcher PID is {os.getpid()} — a Python tool, not KiCad; do not kill it")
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
                try:
                    analyze_one(core, config, report_dir)
                except Exception as e:
                    log(f"  [warning] analysis of {core.name} failed: {e} — "
                        f"continuing to watch for further cores")
            else:
                pending_sizes[core] = size


def main():
    ap = argparse.ArgumentParser(description="Analyze KiCad Linux core dumps into text reports")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH,
                     help=f"Path to the YAML config (default: {DEFAULT_CONFIG_PATH})")
    ap.add_argument("--core", default=None, help="Analyze one existing core file and exit")
    ap.add_argument("--report-dir", default=None,
                     help="Where to write text reports (default: alongside the coredump dir)")
    ap.add_argument("--log-file", default=None,
                     help="Mirror progress output into this file (default: none; "
                          "the linux.analyze_log_file config key sets the same thing)")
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

    if args.log_file:
        log_file = Path(args.log_file).expanduser()
    elif linux_cfg.get("analyze_log_file"):
        log_file = Path(linux_cfg["analyze_log_file"]).expanduser()
    else:
        log_file = None
    configure_file_logging(log_file)

    if args.core:
        analyze_one(Path(args.core).expanduser(), config, report_dir)
    else:
        watch(coredump_dir, config, report_dir)


if __name__ == "__main__":
    main()
