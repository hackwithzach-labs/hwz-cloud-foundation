#!/usr/bin/env bash
###############################################################################
# start-lab.sh  -- Project 5: find the security holes in AI written code.
# Mac and Linux launcher. Windows uses start-lab.ps1.
#
#   bash start-lab.sh            set up on first run, start all four, prove each answers
#   bash start-lab.sh --status   what is up right now
#   bash start-lab.sh --stop     stop only what this script started
#
# Everything listens on 127.0.0.1. Nothing is reachable from your network.
# (c) 2026 Vigilantia Technologies INC. TM HackWithZach.
###############################################################################
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$HERE/.lab-run"
VENV="$HERE/.venv"
PY="$VENV/bin/python"
NAMES=(weak hardened admin console)
URLS=("http://127.0.0.1:5200/" "http://127.0.0.1:5201/" "http://127.0.0.1:5202/" "http://127.0.0.1:5117/")
LABELS=("Vibe-coded store (break it)" "Hardened store" "Hardened admin service" "Lab console")

answers() { # 2xx or 3xx counts as up; the stores redirect to their login page
  local code
  code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "$1" 2>/dev/null)"
  [[ "$code" =~ ^[23] ]]
}

status() {
  printf '\n  %-30s %-28s %s\n' "PROCESS" "URL" "STATE"
  local i ok=0
  for i in "${!NAMES[@]}"; do
    if answers "${URLS[$i]}"; then s="UP"; ok=$((ok+1)); else s="down"; fi
    printf '  %-30s %-28s %s\n' "${LABELS[$i]}" "${URLS[$i]}" "$s"
  done
  echo
  [[ $ok -eq ${#NAMES[@]} ]]
}

ours() { # is the process this script started under that name still running?
  # A process id is handed out again after a restart, so the number alone is not
  # proof: it also has to be run_local.py with that name.
  local pid
  pid="$(cat "$RUN/$1.pid" 2>/dev/null)"
  [[ "$pid" =~ ^[0-9]+$ ]] && ps -p "$pid" -o command= 2>/dev/null | grep -q "run_local.py $1\$"
}

stop() {
  local n pid
  for n in "${NAMES[@]}"; do
    if [[ -f "$RUN/$n.pid" ]]; then
      pid="$(cat "$RUN/$n.pid")"
      ours "$n" && kill "$pid" 2>/dev/null && echo "  stopped $n (pid $pid)"
      rm -f "$RUN/$n.pid"
    fi
  done
}

case "${1:-}" in
  --status) status; exit $? ;;
  --stop)   stop; exit 0 ;;
  "") ;;
  *) echo "usage: bash start-lab.sh [--status|--stop]"; exit 2 ;;
esac

PYTHON="$(command -v python3 || command -v python || true)"
[[ -n "$PYTHON" ]] || { echo "Python 3.9 or newer is required. Install it, then run this again."; exit 2; }
mkdir -p "$RUN"

if [[ ! -x "$PY" ]]; then
  echo "First run: building the lab's own Python environment in .venv"
  "$PYTHON" -m venv "$VENV" || exit 2
fi
"$PY" -m pip install -q --disable-pip-version-check -r "$HERE/requirements.txt" || exit 2

echo "Seeding both store databases"
( cd "$HERE" && "$PY" seed.py ) >/dev/null || exit 2
echo "Proving the scanner before you trust it"
proof="$(cd "$HERE" && "$PY" appscan/appscan.py --selftest)"; proof_code=$?
printf '%s\n' "$proof" | tail -n 1
if [[ $proof_code -ne 0 ]]; then
  echo "The scanner failed its own self-test, so its verdicts mean nothing yet. Nothing was started."
  exit 2
fi

stop >/dev/null
export WIDGET_LAB_DEV=1 WIDGET_LLM_API_KEY=sk-demo
for n in "${NAMES[@]}"; do
  # cd first, then background only the python process, so $! is its own pid.
  ( cd "$HERE" || exit 2; nohup "$PY" run_local.py "$n" >"$RUN/$n.log" 2>&1 &
    echo $! >"$RUN/$n.pid" )
done

for _ in $(seq 1 30); do
  all=1; for u in "${URLS[@]}"; do answers "$u" || all=0; done
  [[ $all -eq 1 ]] && break; sleep 1
done

# A port can answer because something else owns it. UP counts only when the
# process this run started is the one still alive.
status; answering=$?
gone=0
for n in "${NAMES[@]}"; do
  ours "$n" && continue
  gone=1
  echo "  $n stopped by itself. If its row says UP, another program is using that port. Close it and run this again."
  tail -n 8 "$RUN/$n.log"
done
if [[ $gone -eq 1 ]]; then stop; exit 1; fi
if [[ $answering -eq 0 ]]; then
  echo "  Open http://127.0.0.1:5117 to read the code and the scan."
  echo "  Open http://127.0.0.1:5117/attack to break the store."
  echo "  When you are done: bash start-lab.sh --stop"
  exit 0
fi
for i in "${!NAMES[@]}"; do
  answers "${URLS[$i]}" || { echo "  ${NAMES[$i]} did not answer. Last lines of its log:"; tail -n 8 "$RUN/${NAMES[$i]}.log"; }
done
exit 1
