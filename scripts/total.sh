#!/bin/sh
# Adds up the zips that are done in runs/NAME, started with start.sh, and
# prints the summary. Safe to run while the analysis is running. The results
# are in runs/NAME: summary.txt, summary.json, NNN.jsonl.gz.
#
# Usage: ./total.sh NAME
set -eu
cd "$(dirname "$0")"
[ $# -eq 1 ] || { sed -n '2,6p' "$0"; exit 2; }
dir=runs/$1
flags=$(cat "$dir/flags.txt")

cp -n "$dir"/p*/[0-9][0-9][0-9].summary.json "$dir"/p*/[0-9][0-9][0-9].jsonl.gz "$dir/" 2> /dev/null || true
first=$(cd "$dir" && ls [0-9][0-9][0-9].summary.json 2> /dev/null | head -1 | cut -c1-3)
[ -n "$first" ] || { echo "no zip is done yet" >&2; exit 1; }

# Asking for a zip that is done verifies nothing: the tool only adds up every
# zip of the directory.
# shellcheck disable=SC2086
./unlax509 $flags -zips "$(echo "$first" | sed 's/^0*//; s/^$/0/')" -out "$dir" >> "$dir/run.log" 2>&1
cat "$dir/summary.txt"
total=$(wc -l < "$dir/all.txt")
finished=$(cd "$dir" && ls [0-9][0-9][0-9].summary.json | wc -l)
echo
echo "$finished of $total zips done"
pgrep -x unlax509 > /dev/null && echo "still running" || echo "not running"
