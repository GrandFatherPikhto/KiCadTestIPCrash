#!.venv/bin/python
"""
repeat_first_write_crash.py — runs N attempts of "first transaction after a
clean KiCad start" in a row and reports the crash percentage.

WHY: bug #24966 (checkForBusy/m_frame null) is intermittent — the original
report itself notes "on a freshly rebooted Windows it reproduces reliably;
on a warmed-up system it becomes intermittent". A single run (crash / no
crash) proves nothing statistically — neither for the bug itself nor for
testing hypothetical workarounds. Needs a series of identical attempts and
a crash rate, not a single anecdote.

Cross-platform (Windows/Linux). On Linux, raise_core_ulimit() lifts this
process's own core-dump size cap once at startup, so a crashed KiCad child
is actually allowed to write a core file — the system-wide part (where the
kernel puts it, kernel.core_pattern) is a separate one-time root-only setup,
see techdocs/me/gdb_linux_crash_howto.md.

Per-iteration cycle:
  1. Kill KiCad if running — taskkill /IM kicad.exe /F on Windows, pkill -x
     kicad on Linux — then WAIT for the process(es) to actually disappear
     (tasklist on Windows, psutil elsewhere), not just fire the kill and
     trust a flat sleep. A hung kicad.exe can linger for tens of seconds
     even after a forced kill (live evidence 2026-08-22), and starting the
     next instance on top of a survivor silently invalidates the run.
  2. Clean up leftovers — tools/clean_kicad_crash_state.py (currently only
     actually cleans Flatpak/Linux leftovers — safe no-op with a warning on
     Windows, doesn't crash).
  3. Launch KiCad with the given project — on Windows via the explicit
     kicad_exe path (mandatory in the config/--kicad-exe, there is no
     single app id like Flatpak's), on Linux — flatpak run ... <project>.
  4. Wait for IPC readiness (ping + get_board() with retries).
  5. One no-op transaction: begin_commit -> update_items -> push_commit
     (exactly the production path of adapter.commit_with_retry, not a bare
     update_items — see diagnose_first_write_crash.py and the 2026-07-26
     analysis). An ApiError with code AS_BUSY ("KiCad is busy and cannot
     respond...") is NOT the #24966 crash — it's a separate readiness race:
     get_board() (a read) in step 4 already succeeds before pcbnew is ready
     to accept EDITING commands; this race window turned out to be
     noticeably wider on native Windows than on Linux/Flatpak, where it
     didn't show up at all (analysis 2026-07-27). Retried here with
     backoff, the same technique as commit_with_retry in production — not
     counted as a crash.
  6. Record the outcome: ok / crash (dropped connection — this one is
     actually #24966) / busy (still busy after all retries — reported
     separately, not as a crash) / zombie (previous kicad never died after
     the kill, iteration skipped — reported separately too).
  7. Kill KiCad, next iteration.

IMPORTANT: "Schematic Editor open in the session" is the precondition from
issue #24966. Whether it reopens automatically on project launch depends on
whether the PROJECT itself remembered its open windows from last time. If
not, open the Schematic Editor by hand once and save the project (File ->
Save Project) — KiCad will then reopen it automatically on every subsequent
cycle start.

Config (optional): by default reads crash_config.yaml from the repo root.
runs, startup_wait and settle_delay are shared top-level fields. project,
boards_dir and kicad_exe live per-OS under a nested windows: key (read only
if os.name == "nt") or linux: key (read only if os.name != "nt"), so the
same config file carries both Windows and Linux paths side by side without
them conflicting across machines. (A top-level project/boards_dir is still
accepted as a fallback for a single-machine flat config, but the shipped
crash_config.yaml keeps them strictly per-OS.) kicad_exe is mandatory on
Windows (no app-id launch there) and optional on Linux — a direct
executable (e.g. a nightly AppImage/wrapper script not distributed via
Flatpak at all), taking priority over flatpak_branch when both are set.
flatpak_branch also lives under linux: (Linux only, ignored if kicad_exe is
set) — selects the Flatpak branch, e.g. "beta" for org.kicad.KiCad//beta
side by side with the stable org.kicad.KiCad install; omitted/unset
launches plain org.kicad.KiCad (stable). Any CLI flag overrides the
corresponding config field.
crash_log_file (per-OS, optional) — mirror this harness's progress output
here; --log-file on the CLI overrides it. Read from the current OS section,
like kicad_exe.

Usage:
  python tools/repeat_first_write_crash.py                      # everything from crash_config.yaml
  python tools/repeat_first_write_crash.py --runs 20             # config + override runs
  python tools/repeat_first_write_crash.py --project <...> --runs 10 --settle-delay 30   # test hypothesis H1
  python tools/repeat_first_write_crash.py --config other_crash_config.yaml
  python tools/repeat_first_write_crash.py --kicad-exe "<path to kicad.exe>"   # Windows, outside the config
  python tools/repeat_first_write_crash.py --flatpak-branch beta # Linux, outside the config
  python tools/repeat_first_write_crash.py --kicad-exe /usr/bin/kicad-nightly # Linux, non-Flatpak build
"""
import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

import yaml

# Legacy console codepages (Windows cp1251/cp866) can't encode every character
# this script prints (typographic dashes, non-ASCII text) — UTF-8 can encode
# any codepoint, so this avoids both mojibake and outright UnicodeEncodeError
# crashes regardless of the terminal (see kicadstamp_cli.py for the same fix).
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

FLATPAK_APP_ID = "org.kicad.KiCad"
DEFAULT_CONFIG_PATH = "crash_config.yaml"

_LOG_FILE: Path | None = None


def configure_file_logging(log_file: Path | None):
    """Mirror every progress message into a log file (in addition to the
    terminal). Never raises — a logging problem must not crash the harness."""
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
                if msg:
                    f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
                else:
                    f.write("\n")
        except OSError:
            pass  # a logging failure must never break the harness


def load_config(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {}
    with p.open(encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def raise_core_ulimit():
    """Linux only: lift this process's own RLIMIT_CORE (the "may I write a
    core file at all" cap) up to its hard limit, so a crashed KiCad child
    (which inherits rlimits from us at fork/Popen time) is actually allowed
    to dump. A soft limit of 0 (core writing disabled) is a common distro
    default — confirmed on this machine 2026-08-23 (soft 0, hard unlimited).
    This only removes the per-process size cap; it does NOT control where
    the file goes or whether the kernel writes it at all — that's
    kernel.core_pattern, a system-wide (not per-process) setting that
    requires root and is deliberately NOT touched here (see
    techdocs/me/gdb_linux_crash_howto.md for the one-time sudo setup)."""
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    if soft != hard:
        resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))


def _coredump_filter_with_file_backed(current: int) -> int:
    """Return a coredump_filter value with private-file-backed mappings
    (bit 2, +0x4) enabled."""
    return current | 0x4


def raise_coredump_filter():
    """Linux only: enable private-file-backed mappings (bit 2, +0x4) in this
    process's own coredump_filter before any KiCad child is spawned — a
    crashed child inherits it across fork/exec exactly like RLIMIT_CORE (see
    raise_core_ulimit()). The kernel default (0x33) omits those pages, which
    hold the dynamic linker's r_debug/link_map state; without them gdb cannot
    resolve ANY shared library from the resulting core — `info sharedlibrary`
    reports "No shared libraries loaded at this time" even with build-id debug
    symbols correctly installed (confirmed 2026-08-23 on a real #24966 core).

    The value is written with an explicit "0x" prefix: the /proc handler
    parses the string with base 0, so a bare leading zero ("00000037") would
    be read as OCTAL (0o37 = 0x1f, silently dropping the hugetlb bit) and
    "0000003f" would even be rejected with EINVAL — both confirmed live
    2026-08-23. Must run before subprocess.Popen(kicad_exe, ...), same as
    raise_core_ulimit()."""
    path = Path("/proc/self/coredump_filter")
    current = int(path.read_text().strip(), 16)
    path.write_text(f"0x{_coredump_filter_with_file_backed(current):x}\n")


def kill_kicad():
    if os.name == "nt":
        # /IM matches the exact image name kicad.exe, /F forces termination.
        # No-op (non-zero exit, swallowed) if kicad.exe isn't running.
        subprocess.run(["taskkill", "/IM", "kicad.exe", "/F"], capture_output=True)
    else:
        subprocess.run(["pkill", "-x", "kicad"], capture_output=True)


# _list_kicad_pids() must mirror kill_kicad() exactly. kill_kicad() is
# `pkill -x kicad` (Linux) / `taskkill /IM kicad.exe` (Windows) — both match
# ONLY the exact image name. A substring match here made wait_until_dead()
# wait on processes the kill can never reach, producing false "zombie"s:
#   * our own tools (analyze_kicad_crash.py, install_kicad_debug_symbols.py)
#     have "kicad" in the filename (live 2026-08-23, session-start hang);
#   * the kicad AppImage runtime wrapper reports the full AppImage filename
#     via psutil name() and is NOT signaled by `pkill -x kicad` (its kernel
#     comm is "kicad-testing-1", not "kicad") — it only self-exits after its
#     kicad child dies, so a slow wrapper teardown looked like a hung kicad
#     (live 2026-08-23, attempt 4: PID 47276 was the wrapper, not kicad).
# Exact image name == "kicad" therefore matches exactly what kill_kicad()
# can reach, on both OSes.


def _list_kicad_pids():
    """PID of every live kicad process, matched by the same exact image name
    kill_kicad() kills ("kicad" on Linux, "kicad.exe" on Windows) — so
    wait_until_dead() never waits on a wrapper/tool the kill can't reach.
    Defunct (state Z) processes are skipped: they are already dead and only
    linger in the process table until their parent reaps them (the AppImage
    wrapper does this slowly while unmounting FUSE under disk load — live
    2026-08-23), so waiting on them is pointless. tasklist on Windows, psutil
    elsewhere. A failed enumeration returns [] (treated as "no processes")."""
    pids = []
    try:
        if os.name == "nt":
            out = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq kicad.exe", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=10,
            ).stdout
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2 and parts[0].lower() == "kicad.exe":
                    pids.append(int(parts[1]))
        else:
            import psutil  # optional
            for p in psutil.process_iter(["name", "status"]):
                name = p.info["name"] or ""
                if name.lower() != "kicad":
                    continue
                # A defunct process is already dead — psutil still lists it
                # until the parent reaps it, and wait_until_dead() must not
                # wait on a corpse.
                if (p.info["status"] or "").lower() == "zombie":
                    continue
                pids.append(p.pid)
    except Exception as e:
        log(f"[warning] failed to enumerate kicad processes: {e}")
    return sorted(pids)


def wait_until_dead(timeout_s: float = 25.0, poll_s: float = 0.5, context: str = "") -> bool:
    """Wait until no kicad process is alive, polling _list_kicad_pids()
    instead of firing taskkill/pkill and trusting a flat sleep. Returns True
    if every process is gone before the timeout, False if at least one
    survived (a "zombie" candidate). Prints progress while waiting rather
    than sleeping silently — a hung kicad.exe on Windows can take tens of
    seconds to die even after a forced kill (live evidence 2026-08-22), and
    an operator should see that this is expected, not the script hanging."""
    deadline = time.monotonic() + timeout_s
    label = f"[{context}] " if context else ""
    while True:
        pids = _list_kicad_pids()
        if not pids:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        log(f"{label}waiting for kicad.exe PID {pids} to exit, ~{remaining:.0f}s left")
        time.sleep(min(poll_s, remaining))
    return not _list_kicad_pids()


def clean_state(boards_dir: Path):
    subprocess.run(
        [sys.executable, "tools/clean_kicad_crash_state.py", "--boards-dir", str(boards_dir)],
        capture_output=True,
    )


def launch_kicad(project_path: str, kicad_exe: str = None, flatpak_branch: str = None):
    """Windows: there is no app-id launch, so the actual kicad.exe path is
    required explicitly (kicad_exe in the config or --kicad-exe) — no silent
    guessing across install locations/versions, same "explicit beats
    guessing" convention as the rest of the project (e.g.
    --net-template-role). Linux: by default launched by Flatpak app id, no
    path needed — optionally a specific branch (flatpak_branch, e.g. "beta")
    to pick between multiple Flatpak installs of org.kicad.KiCad side by
    side (stable vs beta); unset launches plain org.kicad.KiCad (stable).
    If kicad_exe is also given on Linux (e.g. a nightly AppImage/wrapper
    script not distributed via Flatpak at all — flatpak_branch only ever
    offers stable/beta, never nightly), it takes priority over
    flatpak_branch and is launched directly, exactly like Windows."""
    if os.name == "nt":
        if not kicad_exe:
            sys.exit("[error] Windows requires kicad_exe (path to kicad.exe) in the "
                      "config or via --kicad-exe, e.g.:\n"
                      r'  kicad_exe: "C:\Users\<you>\AppData\Local\Programs\KiCad\10.0\bin\kicad.exe"'
                      "\n  (or wherever your KiCad 10 install actually lives — there can be "
                      "more than one KiCad version installed side by side, double-check "
                      "which one you mean)")
        subprocess.Popen(
            [kicad_exe, project_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    elif kicad_exe:
        subprocess.Popen(
            [kicad_exe, project_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        app_ref = f"{FLATPAK_APP_ID}//{flatpak_branch}" if flatpak_branch else FLATPAK_APP_ID
        subprocess.Popen(
            ["flatpak", "run", app_ref, project_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )


def wait_for_ipc(timeout_s: float) -> bool:
    """
    IMPORTANT: ping() alone isn't enough — it answers as soon as the KiCad
    process itself comes up with the base API server, well BEFORE pcbnew
    actually loads the board and registers its handler. Knocking earlier
    makes get_board() fail with 'ApiError: no handler available for request
    of type ... GetOpenDocuments' — this is NOT bug #24966 (that one drops
    the connection, not a polite ApiError), just a readiness race. So we
    wait for get_board() specifically, not just ping().
    """
    import kipy
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            k = kipy.KiCad(timeout_ms=2000)
            k.ping()
            k.get_board()
            return True
        except Exception:
            time.sleep(1.0)
    return False


def try_commit_once(busy_retries: int = 5, busy_backoff_s: float = 2.0) -> str:
    """Returns "ok" / "crash" / "busy". "busy" (ApiError with code AS_BUSY,
    "KiCad is busy and cannot respond...") is NOT the #24966 crash (that one
    drops the connection, ConnectionError) — it's a separate race:
    get_board() in wait_for_ipc() already succeeds while pcbnew still isn't
    ready to accept EDITING commands (see the 2026-07-27 analysis — this
    window turned out wider on Windows than it had time to show up on
    Linux). Retried with backoff, the same technique as _mutating_call in
    kicadstamp/kicad/adapter.py (production code). If busy never clears
    within all retries — counted as a separate outcome, not mixed into the
    real-crash statistics."""
    import kipy
    from kipy.errors import ApiError, ApiStatusCode
    for attempt in range(1 + busy_retries):
        try:
            k = kipy.KiCad(timeout_ms=15000)
            board = k.get_board()
            fps = list(board.get_footprints())
            if not fps:
                log("  [warning] the board has no footprints — test is impossible, counting as OK")
                return "ok"
            fp = fps[0]
            commit = board.begin_commit()
            board.update_items([fp])
            board.push_commit(commit, "repeat_first_write_crash: no-op")
            return "ok"
        except ApiError as e:
            if e.code == ApiStatusCode.AS_BUSY and attempt < busy_retries:
                wait = busy_backoff_s * (attempt + 1)
                log(f"  [busy] KiCad is not ready to accept writes yet, "
                    f"waiting {wait:.1f}s [{attempt + 1}/{busy_retries}]")
                time.sleep(wait)
                continue
            if e.code == ApiStatusCode.AS_BUSY:
                log(f"  -> busy never cleared within {busy_retries} retries: {e}")
                return "busy"
            log(f"  -> crashed: {type(e).__name__}: {e}")
            return "crash"
        except Exception as e:
            log(f"  -> crashed: {type(e).__name__}: {e}")
            return "crash"


def resolve_runtime_config(config, args, os_name=None):
    """Resolve the per-OS runtime fields with priority CLI flag -> per-OS
    value (windows:/linux:) -> top-level shared fallback.

    project/boards_dir/kicad_exe all resolve the same way; boards_dir has an
    extra built-in default of "test_boards". os_name defaults to os.name but
    can be injected ("nt"/"posix") so tests can exercise both platforms from
    one machine without monkeypatching os."""
    os_name = os_name or os.name
    os_key = "windows" if os_name == "nt" else "linux"
    os_config = config.get(os_key, {})

    return {
        "project": args.project or os_config.get("project") or config.get("project"),
        "boards_dir": args.boards_dir or os_config.get("boards_dir") or config.get("boards_dir", "test_boards"),
        "kicad_exe": args.kicad_exe or os_config.get("kicad_exe"),
        "flatpak_branch": args.flatpak_branch or os_config.get("flatpak_branch"),
    }


def main():
    ap = argparse.ArgumentParser(description="Run a series of first-write crash attempts to measure the crash rate")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH,
                     help=f"Path to the YAML config (default: {DEFAULT_CONFIG_PATH})")
    ap.add_argument("--project", default=None, help="Path to the .kicad_pro file (overrides config)")
    ap.add_argument("--runs", type=int, default=None, help="Number of iterations (overrides config)")
    ap.add_argument("--boards-dir", default=None, help="For clean_kicad_crash_state.py (overrides config)")
    ap.add_argument("--startup-wait", type=float, default=None,
                     help="Timeout for waiting for IPC readiness, in seconds (overrides config)")
    ap.add_argument("--settle-delay", type=float, default=None,
                     help="Pause after IPC readiness before the transaction, H1 hypothesis test (overrides config)")
    ap.add_argument("--kicad-exe", default=None,
                     help="Path to the KiCad executable (overrides config). "
                          "Mandatory on Windows — there is no app-id launch there. On Linux "
                          "optional: if set — launched directly (e.g. a "
                          "nightly wrapper/AppImage not distributed via Flatpak), bypassing "
                          "Flatpak/--flatpak-branch; unset -> plain flatpak run")
    ap.add_argument("--flatpak-branch", default=None,
                     help="Flatpak branch of org.kicad.KiCad, e.g. beta (overrides config; "
                          "Linux only, ignored on Windows). Unset -> plain "
                          "org.kicad.KiCad (stable)")
    ap.add_argument("--log-file", default=None,
                     help="Mirror progress output into this file (default: none; "
                          "the per-OS crash_log_file config key sets the same thing)")
    args = ap.parse_args()

    config = load_config(args.config)

    # project/boards_dir/kicad_exe/flatpak_branch resolve as CLI flag ->
    # per-OS value (windows:/linux:) -> top-level shared fallback, so one
    # config file can hold both machines' paths at once and still work as a
    # flat config on a single machine.
    resolved = resolve_runtime_config(config, args)

    project = resolved["project"]
    if not project:
        ap.error(f"--project not given either in CLI or in {args.config}")
    runs = args.runs if args.runs is not None else config.get("runs", 10)
    boards_dir = resolved["boards_dir"]
    startup_wait = args.startup_wait if args.startup_wait is not None else config.get("startup_wait", 30.0)
    settle_delay = args.settle_delay if args.settle_delay is not None else config.get("settle_delay", 0.0)
    kicad_exe = resolved["kicad_exe"]
    flatpak_branch = resolved["flatpak_branch"]

    os_key = "windows" if os.name == "nt" else "linux"
    os_config = config.get(os_key, {})
    if args.log_file:
        log_file = Path(args.log_file).expanduser()
    elif os_config.get("crash_log_file"):
        log_file = Path(os_config["crash_log_file"]).expanduser()
    else:
        log_file = None
    configure_file_logging(log_file)

    if os.name != "nt":
        raise_core_ulimit()
        raise_coredump_filter()

    # Clean session start: kill whatever kicad is still alive (leftover from a
    # previous run of this script, or left open by hand) and CONFIRM it actually
    # died before trusting any iteration — a survivor would silently invalidate
    # every "clean, fresh instance" attempt below (live evidence 2026-08-22). If
    # it won't die, there is no way to guarantee a clean session, so abort rather
    # than launch on top of a zombie.
    kill_kicad()
    if not wait_until_dead(context="session start"):
        log("[zombie] kicad.exe is still alive after kill and wait — cannot "
            "guarantee a clean session. Terminate the process manually "
            "(Task Manager / taskkill /PID <pid> /F) and re-run the script.")
        sys.exit(1)

    results = []
    for i in range(1, runs + 1):
        log(f"=== attempt {i}/{runs} ===")
        kill_kicad()
        if not wait_until_dead(context=f"attempt {i}"):
            log("  -> [zombie] kicad.exe did not exit within the allotted time — "
                "skipping the attempt, not launching a new instance on top of the old one")
            results.append("zombie")
            continue
        clean_state(Path(boards_dir))
        launch_kicad(project, kicad_exe, flatpak_branch)

        if not wait_for_ipc(startup_wait):
            log("  -> KiCad did not come up within the allotted time, skipping")
            results.append("timeout")
            continue

        pids = _list_kicad_pids()
        if pids:
            # Cross-reference against Hunt-Proc's hunter.log / procdump_kicad_<pid>.txt
            # to tell a real #24966 exception apart from a bare ConnectionError timeout
            # on a still-alive, unexceptioned process (see README problem #1).
            log(f"  [pid] kicad.exe running as PID {pids}")

        if settle_delay > 0:
            time.sleep(settle_delay)

        outcome = try_commit_once()
        results.append(outcome)
        log(f"  -> {outcome.upper()}")

    kill_kicad()

    # "busy" (never cleared within all retries), "timeout" (never came up at
    # all) and "zombie" (previous instance never died, iteration skipped) are
    # NOT #24966 crashes — separate outcomes, kept out of the crash rate so
    # they don't add noise to it.
    ok = results.count("ok")
    crashes = results.count("crash")
    busy = results.count("busy")
    timeout = results.count("timeout")
    zombie = results.count("zombie")
    total = ok + crashes
    log()
    log("===== SUMMARY =====")
    log(f"Runs: {total} (did not come up: {timeout}, busy never cleared: {busy}, "
        f"zombie: {zombie})")
    if total:
        log(f"Crashes: {crashes} ({crashes / total * 100:.0f}%)")
    else:
        log("Crashes: n/a (no run finished ok/crash)")


if __name__ == "__main__":
    main()
