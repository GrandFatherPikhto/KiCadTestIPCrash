#!/usr/bin/env bash
# Controlled reproduction of the "real kicad zombie after pkill -x kicad"
# incident (2026-08-23). Diagnostics only — not production code.
#
# Launches the kicad testing AppImage the same way repeat_first_write_crash.py
# does, waits for the kicad binary to come up, then sends `pkill -x kicad`
# (SIGTERM, no -9) and records which processes linger and for how long.
# Cleans up leftovers at the end.
set -u
APPIMAGE="$HOME/.local/bin/kicad-testing-10.0.6.rc2-x86_64.AppImage"
PROJECT="$HOME/Projects/KiCad/Tests/Power/Power.kicad_pro"
OUT="diagnostics/zombie_repro_$(date +%H%M%S).log"
mkdir -p diagnostics
: > "$OUT"

log() { echo "$(date +%H:%M:%S.%3N) $*" >> "$OUT"; }

snap() {
  log "--- snapshot ---"
  ps -eo pid,ppid,stat,comm,args 2>/dev/null | grep -iE 'kica[d]|dwarfs|AppRun' | grep -v grep >> "$OUT" || true
  mount | grep -iE 'mount_kicad' >> "$OUT" || true
}

alive_kicadish() {
  ps -eo pid,comm 2>/dev/null | awk '$2 ~ /kicad/ {print $1; exit}'
}

log "launching AppImage"
nohup "$APPIMAGE" "$PROJECT" >/dev/null 2>&1 &
launcher=$!
log "launcher pid=$launcher"

# Wait until the kicad binary (comm == "kicad") appears and stays, max 60s.
stable=0
for i in $(seq 1 60); do
  sleep 1
  if ps -eo comm 2>/dev/null | grep -qx 'kicad'; then
    stable=$((stable+1))
    [ "$stable" -ge 2 ] && { log "kicad binary stable after ${i}s"; break; }
  else
    stable=0
  fi
  [ "$i" -eq 60 ] && log "WARN: kicad binary never appeared in 60s"
done

log "=== state BEFORE SIGTERM ==="
snap

log "=== sending: pkill -x kicad ==="
pkill -x kicad
log "pkill rc=$?"

gone=""
for i in $(seq 1 45); do
  sleep 1
  snap
  pid=$(alive_kicadish)
  if [ -z "$pid" ]; then
    log "=== all kicad-ish processes gone after ${i}s ==="
    gone="yes"
    break
  fi
done
[ -z "$gone" ] && log "=== STILL kicad-ish processes alive after 45s ==="

# Dump State/wchan/signal masks for anything still alive.
for p in $(ps -eo pid,comm 2>/dev/null | awk '$2 ~ /kicad/ {print $1}'); do
  log "--- linger pid $p comm=$(cat /proc/$p/comm 2>/dev/null) ---"
  grep -E '^(State|SigIgn|SigCgt|SigBlk|SigPnd)' "/proc/$p/status" 2>/dev/null >> "$OUT"
  echo "wchan: $(cat /proc/$p/wchan 2>/dev/null)" >> "$OUT"
done

log "=== cleanup (SIGKILL leftovers + unmount) ==="
pkill -9 -x kicad 2>/dev/null
pkill -9 -f 'mount_kicad' 2>/dev/null
for m in $(mount | grep -oE '/tmp/\.mount_kicad[^ ]*' | sort -u); do
  fusermount -u "$m" 2>/dev/null && log "unmounted $m" || log "unmount failed $m"
done

echo "=== log file: $OUT ==="
cat "$OUT"
