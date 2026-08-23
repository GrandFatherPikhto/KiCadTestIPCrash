# KiCadTestIPCrash

A dedicated project for reproducing, diagnosing, and reporting KiCad's IPC API
crash — GitLab issue **#24966**. Split out of KiCadStamp on 2026-08-22: the
crash investigation had grown a whole toolkit of its own (a stress-test
harness, a separate Windows crash-catching daemon, dump triage, symbol
management) and KiCad upstream is visibly stuck on this bug, so it earned its
own repo instead of staying a side-quest inside KiCadStamp.

---

## The bug: #24966 — IPC API crash on the first write of a session

A null dereference in `API_HANDLER_EDITOR::checkForBusy()` (`m_frame ==
nullptr`), reachable from several editor-mutating IPC entry points. The
symptom on the client side is a **dropped connection** (`ConnectionError`),
not a polite `ApiError`.

- **Trigger:** not any mutating IPC call — specifically the session's first
  `begin_commit()` / `push_commit()` transaction. Interactive GUI actions
  (e.g. a flip via `run_action(...)`) go through a different API path that
  bypasses commit and does not "warm up" the vulnerable state.
- **Precondition:** the crash only fires if the **Schematic Editor is open**
  in the session. PCB-Editor-only sessions complete the same scenario
  cleanly. Matches the precondition documented in the original GitLab report.
- **Practical corollary:** if the first write happens with only the PCB
  Editor open, opening the Schematic Editor *afterwards* is usually safe —
  do the first IPC placement run PCB-Editor-only, then open Schematic Editor
  for the rest of the session.
- **Confirmed bucket (Windows, full symbolized stack, 2026-08-21/22):**
  `NULL_POINTER_READ_c0000005__eeschema.dll!API_HANDLER_EDITOR::checkForBusy`
  — stack: `wxEvtHandler` → `wxAppConsoleBase::CallEventHandler` →
  `kicommon!KICAD_API_SERVER::handleApiEvent` → `kicommon!API_HANDLER::Handle`
  → the `BeginCommit` handler lambda → `checkForBusy` → null-pointer read.
  Reproduced identically across many independent dumps, both via GUI actions
  (Placer Redraw) and via the automated harness below.
- **Status:** reproduced on KiCad 10.0.4 through 10.0.6 (`10.0.6.50856`
  confirmed on Windows `10.0.26100.1`), on both Windows and Linux
  (Flatpak `beta`, apt `kicad-nightly` before a since-superseded build fixed
  it there). Reporting upstream has been deliberately postponed while more
  data accumulates — do not draft/post a GitLab update without checking
  current intent first.

### A second, separate, unconfirmed finding — do not conflate with #24966

Found 2026-08-22 while triaging accumulated crash dumps: two dumps, same
PID, 61 seconds apart —
`STACK_OVERFLOW_c00000fd__pcbnew.dll` (150+ frames of identical recursion)
immediately followed by `HEAP_CORRUPTION_c0000005_heap_corruption!kicad.exe`
(an access violation inside `ntdll!RtlpHpFreeHeap`). Different module family
(pcbnew, not eeschema), different exception codes, no IPC/`API_HANDLER` in
either stack — this is **not** #24966. Working hypothesis: a cascade (the
stack overflow corrupts state, the heap-free crash follows as a consequence),
not two independent bugs — unconfirmed. No repro steps yet, no upstream
report. Only 2 dump files exist for it; treat as an open side-investigation,
not part of the #24966 evidence.

---

## Toolkit — where each piece actually lives

This project does not (yet) own every tool involved — some pieces are still
in KiCadStamp, one is a fully separate repo:

| Tool | Lives in | Purpose |
|---|---|---|
| `repeat_first_write_crash.py` | **here** | Runs N clean-start attempts in a row, reports a crash rate instead of a single anecdote |
| `diagnose_first_write_crash.py` | KiCadStamp, `kicadstamp/diagnostics/` (off-limits to edit) | Step-by-step ladder for a *single* run — pinpoints exactly which step in connect→read→write dies |
| `clean_kicad_crash_state.py` | KiCadStamp, `tools/` | Cleans stale Flatpak IPC sockets/locks and project `.lck` files after a crash (Linux/Flatpak only; safe no-op on Windows) |
| **Hunt-Proc** (`hunt-proc.ps1`) | separate repo, `D:\Projects\PowerShell\Hunt-Proc\` — [GrandFatherPikhto/HuntProc](https://github.com/GrandFatherPikhto/HuntProc) | Windows background daemon: attaches ProcDump to every `kicad.exe`, auto-analyzes dumps with `cdb`, prints a verdict |
| `install_kicad_debug_symbols.py` | **here** | One-time (per KiCad version) setup: unpacks a downloaded `*-dbgsym.tar.zst` into a build-id-keyed symbol tree gdb finds automatically |
| `analyze_kicad_crash.py` | **here** | Linux's Hunt-Proc equivalent: watches for new core dumps (or analyzes one on demand), runs `gdb`, writes a text verdict + full backtrace report |

**Known gap:** `repeat_first_write_crash.py`'s `clean_state()` calls
`tools/clean_kicad_crash_state.py` via a path hardcoded relative to
KiCadStamp's repo root. Run from *this* repo, that path doesn't exist — the
subprocess call fails silently (`capture_output=True` swallows the error),
so the cleanup step is currently a silent no-op here. Not yet fixed; either
copy the cleanup script over or point the call back at KiCadStamp.

---

## Known problems catching the crash

Reliably catching #24966 turned out to be its own investigation, separate
from the bug itself. In rough order of how much time each one cost:

### 1. `ConnectionError` does not reliably mean "#24966 happened"

The stress harness classifies any dropped connection as `crash`. Confirmed
2026-08-22 by cross-checking Hunt-Proc's own per-PID exception log: one PID
that the harness logged as `CRASH` (`ConnectionError: Timed out`) had **zero**
exceptions in ProcDump's log for that PID — no `C0000005`/`C0000409`/
`80000003` ever fired, just an ordinary forced-kill exit. So that particular
"crash" was very likely a bare IPC timeout with `kicad.exe` still alive and
unexceptioned, not #24966. Meanwhile a different PID in the same run *did*
throw a real `C0000005` — confirmed via a full symbolized dump, same bucket
as #24966 above. **The harness's own outcome label cannot disambiguate the
two** — only Hunt-Proc's per-PID `procdump_kicad_<pid>.txt` log (an
`Exception:` line present vs. absent) can. Treat this script's crash-rate
percentage as an upper bound, not a confirmed #24966 rate, unless
cross-checked this way.

### 2. `AS_BUSY` readiness race (understood, not a crash)

`ping()` answers as soon as the base API server comes up, well before
pcbnew actually loads the board and registers its handler — hitting a write
in that window returns `ApiError(AS_BUSY)`, not a crash. This race window is
noticeably wider on native Windows than on Linux/Flatpak (didn't show up
there at all). Retried with backoff in the harness, same technique as
production's `commit_with_retry`.

### 3. The "zombie" false alarm — self-inflicted by the crash-catcher itself

For weeks, `kicad.exe` appeared to hang for 25–90+ seconds after a forced
kill in a way indistinguishable from a real deadlock. Root-caused
2026-08-22: Hunt-Proc's `-t` flag (dump on *any* process termination, not
just crashes) attaches ProcDump as a debugger — while a debugger holds a
terminating process to write its exit dump, the OS keeps the PID visible to
`tasklist`/enumeration for the entire write (a 4+ GB full dump can take
45–90+ seconds). Confirmed by killing Hunt-Proc entirely and re-running the
harness: zero zombies in 5/5 attempts. **Fixed in Hunt-Proc v3.5**: `-t` is
now gated behind an explicit `DumpOnTermination` config flag, default
`false`, so a normal clean exit is never dumped at all (previously the flag
didn't exist and `-t` was hardcoded on). One practical wrinkle survives even
with the fix: a *genuine* crash dump write still holds the PID for the same
70–90 seconds, so "zombie" in the harness's own vocabulary is not purely
"artifact" even now — cross-check the PID's procdump log (see problem #1)
before assuming either way.

### 4. Forced-kill exit code can't distinguish anything

`taskkill /F` (what the harness uses between iterations) always yields exit
code `0x00000001` via `TerminateProcess` — the same code whether the process
was healthy, mid-crash, or anything else. Hunt-Proc's own "skip cdb analysis
for a clean exit" heuristic only special-cases exit code `0x00000000`, so it
never actually fires against this harness's forced kills; only the
`Exception:` line in the per-PID log (or lack of it) is trustworthy.

### 5. Symbol resolution: "nearest exported symbol" is often not the real function

`!analyze`'s `SYMBOL_NAME` is frequently hundreds of KB past the crash
address — e.g. `_eeschema!FOOTPRINT_PREVIEW_PANEL_BASE::Create+0x6d7ad`
(offset ~448 KB) or `_pcbnew!GetKicadPluginClass+0x36b546` (offset ~223 KB).
KiCad's public `kicad-stable` symbol channel only serves export symbols, not
real private PDBs — `kicad-testing` does host real PDBs, and per-channel
symbol caches are required (mixing PDBs of the same module name but
different content across channels corrupts the cache). **Never assert a
"nearest symbol" name as the actual crashing function in an upstream
report** — it's frequently wrong.

### 6. Disk: full dumps are 4–4.5 GB each

A crash-hunting session accumulates dumps fast — 73 GB across 14 dumps in
about two days of testing was observed 2026-08-22. Before bulk-deleting,
categorize by `FAILURE_BUCKET_ID` first: keep 1–2 representative dumps per
confirmed-real bucket plus anything with a bucket not seen before, discard
confirmed duplicates and confirmed `-t`-exit artifacts (recognizable by
`BREAKPOINT_80000003` on an idling thread with no real exception context —
`win32u!NtUserMsgWaitForMultipleObjectsEx`, an nng.dll worker thread, etc. —
"Minidump doesn't have an exception context" in the analysis is the tell).

### 7. Windows and Linux need fundamentally different capture models

Linux catches crashes **synchronously**, built into the kernel
(`core_pattern` fires at the moment of the crash) — no daemon needs to be
running. Windows has no equivalent without WER/ProcDump *as a standing
service* — hence Hunt-Proc existing as a daemon at all. A Linux-side watcher
(`inotifywait` + auto-`gdb`) is a nice-to-have for repeat hunts, not a
requirement the way Hunt-Proc is on Windows.

### 8. Linux/Flatpak-specific gotchas (all actually hit during real hunts)

- The `.Debug` symbol extension for a Flatpak app does **not** show up in a
  plain `flatpak remote-ls` (hidden by default) — install by exact name
  (`org.kicad.KiCad.Debug//stable`), don't treat an empty grep as proof it's
  unavailable. Fallback: `debuginfod` (`DEBUGINFOD_URLS=https://debuginfod.flathub.org/`).
- Ubuntu's default crash handler (**apport**) often fails on a
  Flatpak-sandboxed process (namespace mismatch) — `journalctl -k | grep -i
  segfault` still shows the fault (no symbols) even when `/var/crash/` is
  empty. Workaround: point `core_pattern` at a plain absolute path under
  `$HOME` so the kernel writes it directly, bypassing the handler.
- `ulimit -c unlimited` must be set in the **same shell** that launches
  KiCad — launching from a desktop icon inherits the systemd session's
  limits (commonly `ulimit -c 0`), silently forbidding any core at all.

### 9. Linux AppImage: the runtime wrapper is not a kicad process

With the AppImage build (`linux.kicad_exe`), one launch spawns **two**
processes with "kicad" in the name: the real `kicad` binary and the AppImage
runtime wrapper (`kicad-testing-<version>.AppImage`; kernel comm truncated to
`kicad-testing-1`) that owns the FUSE mount plus a `dwarfs` server.
`kill_kicad()` = `pkill -x kicad` signals only the `kicad` binary — never the
wrapper. The wrapper self-exits after its kicad child dies (forking a detached
cleanup that unmounts the FUSE), which under disk load from multi-GB core dumps
can exceed the 25s `wait_until_dead()` timeout and look exactly like a hung
kicad ("zombie"). Root-caused 2026-08-23: PID 47276 was the wrapper, not kicad.
Fixed by matching the exact image name `kicad` in `_list_kicad_pids()`,
mirroring `pkill -x kicad`, so the wrapper is no longer waited on. (Side
effect: a differently-named build such as `kicad-nightly` is also no longer
tracked — `pkill -x kicad` can't kill it either, so it needs an explicit
`--kicad-exe` plus a matching kill.)

### 10. gdb can't resolve any shared library — `coredump_filter` omits file-backed mappings

The kernel's default `coredump_filter` (`0x33`, see
`/proc/self/coredump_filter`) does **not** include private file-backed
mappings (bit 2). Those pages hold the dynamic linker's `r_debug`/`link_map`
state — exactly what gdb reads to learn which shared libraries were loaded. A
core written under the default filter is technically valid (it still carries
the `NT_FILE` note) but `gdb -ex "info sharedlibrary"` reports
`No shared libraries loaded at this time`, and every `bt full` frame resolves
to `?? ()` even with build-id debug symbols installed and matched. Fixed by
`repeat_first_write_crash.py`'s `raise_coredump_filter()` (bit 2, `+0x4`), set
once before the first KiCad launch — inherited across fork/exec exactly like
`RLIMIT_CORE`. The proc handler parses the value with base 0, so it must be
written with an explicit `0x` prefix (`0x37`, not `00000037` — the latter is
read as octal `0o37` = `0x1f`). Cores written before the fix cannot be
retroactively symbolized.

### 11. A crashed AppImage kicad lingers as a Unix zombie until reaped

After the kernel finishes writing a ~4.2 GB core (~2s on NVMe), the crashed
kicad becomes a classic Unix zombie (state Z): dead, but still in the process
table until its parent — the AppImage runtime wrapper — calls `wait()`. That
wrapper is itself busy unmounting the FUSE mount, which can stall under the
same disk load, so the reap is delayed; `psutil` still lists zombies, and
`_list_kicad_pids()` therefore kept "seeing" the dead kicad for ~20s, which
was misreported as a zombie. Fixed by skipping defunct (status `"zombie"`)
processes in `_list_kicad_pids()` — a corpse is not a live kicad and must not
be waited on. (The Windows equivalent is problem #3, but there the PID is held
by ProcDump writing a dump, not by an unreaped zombie.)

---

## How to catch and analyze a dump

### Windows (Hunt-Proc)

1. Run `hunt-proc.ps1` (background daemon) — see
   [GrandFatherPikhto/HuntProc](https://github.com/GrandFatherPikhto/HuntProc)
   for setup. It attaches ProcDump to every `kicad.exe`, analyzes fresh
   dumps with `cdb` in the background, and prints a verdict
   (`FAILURE_BUCKET_ID` + top stack frames) to its log.
2. Leave `DumpOnTermination` off (default) unless you specifically want a
   dump of every clean exit too — leaving it on reintroduces problem #3
   above.
3. Manual one-off analysis of an existing dump:
   ```powershell
   .\hunt-proc.ps1 -Analyze "D:\dumps\kicad_YYMMDD_HHMMSS.dmp"
   ```
4. Manual `cdb` invocation if you need it directly:
   ```
   cdb -z <dump.dmp> -y "SRV*<local cache>*https://symbols.kicad.org/kicad-testing" -c "!analyze -v; q"
   ```

### Linux

1. Quick, no-setup check: `journalctl -k | grep -i segfault` — gives an
   address and module even with no core file.
2. Full core + backtrace (Flatpak): set `core_pattern` to a plain path under
   `$HOME`, `ulimit -c unlimited` in the launching shell, reproduce, then:
   ```bash
   flatpak run --command=gdb org.kicad.KiCad -batch -ex "bt full" -ex quit -c ~/coredumps/<file>
   ```
   Native (apt) install: `gdb /usr/bin/kicad <corefile>` directly, symbols
   via `apt install kicad-dbgsym` or plain debuginfod.
3. **AppImage build (this repo's setup) — automated, text reports:**
   `analyze_kicad_crash.py` is the Hunt-Proc equivalent for this case — it
   watches for new core dumps and writes a `bt full` text report per crash
   automatically (or analyzes one file on demand via `--core`). One-time
   setup (root-only `core_pattern` change, debug symbol install via
   `install_kicad_debug_symbols.py`) is documented step by step in
   `techdocs/me/gdb_linux_crash_howto.md` (internal notes, not committed).
   Confirmed 2026-08-23: resolves straight to
   `API_HANDLER_EDITOR::checkForBusy() at api_handler_editor.cpp:207` — the
   #24966 bucket, from a real 5/5 repro. The AppImage remounts at a path
   that's gone by analysis time, so the script re-mounts a throwaway copy and
   uses gdb's `set substitute-path` to bridge the old (recorded-in-the-core)
   and new (live) mount paths. This build is a static-pie/sharun binary (no
   PT_INTERP), so gdb can't enumerate its libraries via the usual SVR4
   r_debug mechanism — the script instead reads `info proc mappings` (the
   core's NT_FILE note), finds which module each frame address falls into,
   and hand-loads it via `add-symbol-file <file> -o <base>` before `bt full`.
   Debug symbols themselves are matched by build-id, not by path.

---

## Recommended workflow

1. **Clean state** first if the previous session crashed (currently only
   works from within KiCadStamp — see the known gap above).
2. **One precise diagnostic run** (`diagnose_first_write_crash.py` in
   KiCadStamp) to see exactly which step dies this time.
3. **A batch run** (`repeat_first_write_crash.py --runs N`, here) for a
   crash rate under a specific condition — not a single anecdote.
4. **Hunt-Proc running throughout**, `DumpOnTermination` off, so any real
   crash gets a full symbolized dump automatically, and cross-check its
   per-PID log against the harness's own `crash`/`zombie` labels before
   trusting either (problems #1 and #3 above).

---

## Current reproducibility data (as of 2026-08-22)

- GUI-triggered (Placer Redraw, clone_placements): 5/5 identical dumps
  across two independent placements (`XTAL_8MHZ`, `XTAL_32KHZ`), same bucket.
- Harness-triggered (`repeat_first_write_crash.py`, Hunt-Proc's `-t` still
  active that session): 60% (3/5), then 25% (1/4 + 1 zombie) across two
  independent runs — combined ~44% of valid attempts, only later confirmed
  to mix real #24966 crashes with non-crash `ConnectionError` timeouts (see
  problem #1) until cross-checked against Hunt-Proc's exception log.
- Old evidence (2026-07-18, `BEAST_analysis.txt`) re-identified 2026-08-21/22
  as the same #24966 bucket, not the previously-assumed separate `nng.dll`
  issue — meaning this bug has been reproducible on this machine since at
  least mid-July, across several KiCad 10.0.x point releases.
