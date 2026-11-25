#!/bin/sh
# Starts, or resumes, the analysis of the last week of every usable log of
# Google's log list, each in runs/NAME, with one process per log: a log only
# gets the requests of one process, which limits them.
#
# Usage: ./start-live.sh [PROCESSES] [WORKERS]
#
#   PROCESSES  logs read at a time, default 24
#   WORKERS    workers per process, default: CPUs / PROCESSES
#
# Environment:
#
#   SKIP         names of the logs to leave out, separated by spaces
#   SINCE        how far back from the last entry of each log, default 168h
#   RATE         entries read per second from an RFC 6962 log, at most:
#                default 2000
#   RATE_STATIC  the same for a static log: default 0, no limit
#   RATES        the rate of the logs that need their own, as NAME=RATE,
#                separated by spaces
#   FETCHERS     requests to a log in flight, default 8
#   EXTRA        extra flags for the tool
#
# SINCE and EXTRA have to be the same every time.
#
# Example, without the RFC 6962 logs of TrustAsia, and with a lower rate for
# a log that refuses the one of the others:
#
#   SKIP="trustasia_hetu2027 trustasia_log2026a trustasia_log2026b" RATE=4000 RATES="cloudflare_nimbus2027=2000" ./start-live.sh
#
# A rate above what a log accepts is slower than one below: the log is asked
# again after every wait, and refuses again.
#
# Like start.sh, it runs from the directory it is in, next to the binary and
# roots-tesseract.json.
#
# The log list is downloaded once, to runs/log_list.json. For each log, the
# entries to read are chosen once, and written to runs/NAME/window.json. Then
# each log gets a process, which reads its chunks one after the other, in
# runs/NAME/p1. RFC 6962 logs go first: they take the longest, as RATE sets
# their pace. When a log asks to slow down, its process does, and says so in
# runs/NAME/p1/run.log. runs/queue.log tells which logs are done, and which
# ones failed.
#
# Run ./total.sh NAME at any time for the results of a log so far. Running
# this again after a stop resumes: chunks that are done are skipped, and the
# logs that failed are tried again.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in -*) sed -n '2,46p' "$0"; exit 2 ;; esac
procs=${1:-24}
workers=${2:-$(( $(nproc) / procs ))}
[ "$workers" -ge 1 ] || workers=1
since=${SINCE:-168h}
fetchers=${FETCHERS:-8}
list=runs/log_list.json

if { [ -e runs/queue.pid ] && kill -0 "$(cat runs/queue.pid)" 2> /dev/null; } || pgrep -x unlax509 > /dev/null; then
  echo "already running: wait for it, or stop it with: kill $(cat runs/queue.pid 2> /dev/null); pkill -x unlax509" >&2
  exit 1
fi

mkdir -p runs
if [ ! -e "$list" ]; then
  curl -sSf -o "$list.tmp" https://www.gstatic.com/ct/log_list/v3/log_list.json
  mv "$list.tmp" "$list"
fi
./unlax509 -list-logs -log-list "$list" > runs/logs.txt

# The logs to read: 0 for an RFC 6962 log and 1 for a static one, the name of
# the log, and its rate.
: > runs/jobs.txt
while read -r name url kind; do
  case " ${SKIP:-} " in *" $name "*) echo "$name: left out"; continue ;; esac
  dir=runs/$name
  mkdir -p "$dir/p1"
  flags="-log $url -since $since -shortcut ${EXTRA:-}"
  if [ -e "$dir/flags.txt" ] && [ "$(cat "$dir/flags.txt")" != "$flags" ]; then
    echo "$dir was started with other flags: $(cat "$dir/flags.txt")" >&2
    exit 1
  fi
  echo "$flags" > "$dir/flags.txt"
  cp roots-tesseract.json "$dir/"
  order=1 rate=${RATE_STATIC:-0}
  if [ "$kind" = rfc6962 ]; then order=0 rate=${RATE:-2000}; fi
  for r in ${RATES:-}; do
    if [ "${r%%=*}" = "$name" ]; then rate=${r#*=}; fi
  done

  # Choose the entries to read, and fetch the roots of the log, once: later
  # runs have to use the same ones.
  # shellcheck disable=SC2086
  if ! ./unlax509 $flags -log-list "$list" -fetchers "$fetchers" -max-entries-per-second "$rate" -print-chunks -out "$dir" > "$dir/all.txt.tmp" 2>> "$dir/run.log"; then
    echo "$name: cannot choose the entries to read, see $dir/run.log. Run this again to retry" >&2
    continue
  fi
  mv "$dir/all.txt.tmp" "$dir/all.txt"
  cp "$dir/window.json" "$dir/roots-og-log.json" "$dir/roots-tesseract.json" "$dir/p1/"
  todo=0
  while read -r chunk; do
    [ -e "$dir/p1/$(printf %03d "$chunk").summary.json" ] || todo=$((todo + 1))
  done < "$dir/all.txt"
  echo "$name: $(wc -l < "$dir/all.txt") chunks, $todo to do"
  [ "$todo" -eq 0 ] || echo "$order $name $rate" >> runs/jobs.txt
done < runs/logs.txt

[ -s runs/jobs.txt ] || { echo "nothing to do"; exit 0; }
shuf runs/jobs.txt | sort -s -k1,1n -o runs/jobs.txt
echo "$(wc -l < runs/jobs.txt) logs to read, $procs at a time, with $workers workers each"

# shellcheck disable=SC2016
W=$workers F=$fetchers nohup xargs -P "$procs" -L 1 sh -c '
  dir=runs/$2 out=runs/$2/p1
  if GOMAXPROCS=$W ./unlax509 $(cat "$dir/flags.txt") -fetchers "$F" -max-entries-per-second "$3" -zips all -workers "$W" -out "$out" >> "$out/run.log" 2>&1; then
    echo "$2: done"
  else
    echo "$2: failed, see $out/run.log"
  fi
' log < runs/jobs.txt >> runs/queue.log 2>&1 &
echo $! > runs/queue.pid
echo "started. Progress: tail $PWD/runs/queue.log, and tail -qn1 $PWD/runs/*/p1/run.log"
