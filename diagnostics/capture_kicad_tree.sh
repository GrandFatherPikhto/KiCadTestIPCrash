#!/usr/bin/env bash
# Temporary diagnostic: sample the kicad AppImage process tree while the
# repeat_first_write_crash.py harness runs, to capture comm names and the
# process lifecycle after `pkill -x kicad`. Diagnostics only — not production.
#
# Usage: bash diagnostics/capture_kicad_tree.sh [seconds]
set -u
SECONDS_TOTAL="${1:-90}"
OUT="diagnostics/kicad_tree_$(date +%H%M%S).log"
mkdir -p diagnostics
: > "$OUT"

prev=""
for i in $(seq 1 "$SECONDS_TOTAL"); do
  ts=$(date +%H:%M:%S.%3N)
  # pid ppid stat comm args; only rows whose comm/cmdline smells like kicad.
  line=$(ps -eo pid,ppid,stat,comm,args 2>/dev/null \
    | grep -iE 'kicad|dwarfs|AppRun' \
    | grep -v grep \
    | tr '\n' '|')
  if [ "$line" != "$prev" ]; then
    echo "$ts :: $line" >> "$OUT"
    prev="$line"
  fi
  sleep 1
done

echo "=== UNIQUE comm values observed ==="
grep -oE '[A-Za-z0-9_.-]*(kicad|dwarfs|AppRun)[A-Za-z0-9_.-]*' "$OUT" | sort | uniq -c
echo
echo "=== full timeline ($OUT) ==="
cat "$OUT"
