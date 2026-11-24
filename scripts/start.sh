#!/bin/sh
# Starts, or resumes, the analysis of one log in runs/NAME, with several
# processes: one process does not use all the CPUs of a large machine.
#
# Usage: ./start.sh NAME ARCHIVE ROOTS_LOG [PROCESSES] [WORKERS]
#
#   NAME       name of the run: results go to runs/NAME
#   ARCHIVE    path of the log in the archive bucket, such as eu1/xenon2026h1
#   ROOTS_LOG  path of a live log of the same operator to take the roots of,
#              such as eu1/xenon2026h2: archived logs no longer serve get-roots
#   PROCESSES  default 6
#   WORKERS    workers per process, default: CPUs / PROCESSES
#
# Example: ./start.sh xenon2026h1 eu1/xenon2026h1 eu1/xenon2026h2
#
# Each process gets its own zips and its own directory runs/NAME/pN. Run
# ./total.sh NAME at any time for the results so far. Running this again after
# a stop resumes: zips that are done are skipped. EXTRA holds extra flags for
# the tool, which have to be the same every time.
set -eu
cd "$(dirname "$0")"
[ $# -ge 3 ] || { sed -n '2,19p' "$0"; exit 2; }
name=$1 archive=$2 rootslog=$3
procs=${4:-6}
workers=${5:-$(( $(nproc) / procs ))}
bucket=https://storage.googleapis.com/archives.certificate.transparency.goog/ct.googleapis.com/logs
dir=runs/$name

if pgrep -x unlax509 > /dev/null; then
  echo "unlax509 is already running: wait for it, or stop it with: pkill -x unlax509" >&2
  exit 1
fi

mkdir -p "$dir"
flags="-archive $bucket/$archive -og-log-roots https://ct.googleapis.com/logs/$rootslog/ct/v1/get-roots -readahead 8 -shortcut ${EXTRA:-}"
if [ -e "$dir/flags.txt" ] && [ "$(cat "$dir/flags.txt")" != "$flags" ]; then
  echo "$dir was started with other flags: $(cat "$dir/flags.txt")" >&2
  exit 1
fi
echo "$flags" > "$dir/flags.txt"

# Every process has to use the same roots: fetch them once.
if [ ! -e "$dir/roots-og-log.json" ]; then
  curl -sSf -o "$dir/roots-og-log.json.tmp" "https://ct.googleapis.com/logs/$rootslog/ct/v1/get-roots"
  mv "$dir/roots-og-log.json.tmp" "$dir/roots-og-log.json"
fi
cp roots-tesseract.json "$dir/"

# The zips of the log, in random order so that partial results are spread
# over the log, without the ones that are done.
curl -sSf "$bucket/$archive/manifest.json" | grep -o '"[0-9][0-9][0-9]\.zip"' | tr -d '"' | sed 's/\.zip//' | shuf > "$dir/all.txt"
[ -s "$dir/all.txt" ] || { echo "no zips found for $archive" >&2; exit 1; }
: > "$dir/remaining.txt"
for z in $(cat "$dir/all.txt"); do
  ls "$dir"/p*/"$z.summary.json" > /dev/null 2>&1 || echo "$z" >> "$dir/remaining.txt"
done
echo "$name: $(wc -l < "$dir/all.txt") zips, $(wc -l < "$dir/remaining.txt") to do, $procs processes of $workers workers"

for i in $(seq 1 "$procs"); do
  zips=$(awk -v n="$procs" -v i="$i" 'NR % n == i % n { printf "%s%d", sep, $1; sep = "," }' "$dir/remaining.txt")
  [ -n "$zips" ] || continue
  mkdir -p "$dir/p$i"
  cp "$dir/roots-og-log.json" "$dir/roots-tesseract.json" "$dir/p$i/"
  # shellcheck disable=SC2086
  GOMAXPROCS=$workers nohup ./unlax509 $flags -zips "$zips" -workers "$workers" -out "$dir/p$i" >> "$dir/p$i/run.log" 2>&1 &
done
echo "started. Progress: tail -qn1 $PWD/$dir/p*/run.log"
