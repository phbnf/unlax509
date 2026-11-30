#!/bin/sh
# Starts, or resumes, the replay of Sectigo's tiger2026h1 log in
# runs/tiger2026h1, with six processes of 64 workers: what start.sh does, for
# a log that start.sh cannot start.
#
# The archive of tiger2026h1 is on the Internet Archive, not in Google's
# bucket. It has no manifest.json, and it is split in two items:
# ct_sectigo_tiger2026h1 holds the zips 000 to 086, and
# ct_sectigo_tiger2026h1_ext1 the zips 087 to 119. A process reads a single
# archive, so four processes share the first item, and two the second.
#
# Usage: ./start-tiger.sh
#
# Like start.sh, it runs from the directory it is in, next to the binary and
# roots-tesseract.json. Run ./total.sh tiger2026h1 at any time for the results
# so far. Running this again after a stop resumes: each process skips the zips
# it has done.
#
# These are the commands that the replay behind
# results/no-sunlight/tiger2026h1 was
# started with, by hand, on a machine with 384 vCPUs. Two things differ:
#  - Names. The tool had output format 8 then: the flag was -argon-roots, and
#    the file roots-argon.json.
#  - The roots of the log. They are fetched here. They were then copied from
#    a test replay of zip 000, which had fetched them from the same URL an
#    hour before.
set -eu
cd "$(dirname "$0")"

if pgrep -x unlax509 > /dev/null; then
  echo "unlax509 is already running: wait for it, or stop it with: pkill -x unlax509" >&2
  exit 1
fi

A=https://archive.org/download/ct_sectigo_tiger2026h1
R=https://tiger2026h1.ct.sectigo.com/ct/v1/get-roots
F="-og-log-roots $R -readahead 8 -workers 64 -shortcut"
D=runs/tiger2026h1

# Every process has to use the same roots: fetch them once.
mkdir -p $D
if [ ! -e $D/roots-og-log.json ]; then
  curl -sSf -o $D/roots-og-log.json.tmp $R
  mv $D/roots-og-log.json.tmp $D/roots-og-log.json
fi
cp roots-tesseract.json $D/
for i in 1 2 3 4 5 6; do mkdir -p $D/p$i; cp $D/roots-tesseract.json $D/roots-og-log.json $D/p$i/; done

# What total.sh needs: the flags of the replay, and the zips of the log.
echo "-archive $A $F" > $D/flags.txt
seq 0 119 > $D/all.txt

# shellcheck disable=SC2086
GOMAXPROCS=64 nohup ./unlax509 -archive $A $F -zips 0-21 -out $D/p1 >> $D/p1/run.log 2>&1 &
# shellcheck disable=SC2086
GOMAXPROCS=64 nohup ./unlax509 -archive $A $F -zips 22-43 -out $D/p2 >> $D/p2/run.log 2>&1 &
# shellcheck disable=SC2086
GOMAXPROCS=64 nohup ./unlax509 -archive $A $F -zips 44-65 -out $D/p3 >> $D/p3/run.log 2>&1 &
# shellcheck disable=SC2086
GOMAXPROCS=64 nohup ./unlax509 -archive $A $F -zips 66-86 -out $D/p4 >> $D/p4/run.log 2>&1 &
# shellcheck disable=SC2086
GOMAXPROCS=64 nohup ./unlax509 -archive ${A}_ext1 $F -zips 87-103 -out $D/p5 >> $D/p5/run.log 2>&1 &
# shellcheck disable=SC2086
GOMAXPROCS=64 nohup ./unlax509 -archive ${A}_ext1 $F -zips 104-119 -out $D/p6 >> $D/p6/run.log 2>&1 &
echo "started. Progress: tail -qn1 $PWD/$D/p*/run.log"
