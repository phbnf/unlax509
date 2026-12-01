#!/usr/bin/env python3
"""Adds up the results of several logs, and prints a table with a line per log.

Usage: ./global-summary.py DIR

DIR holds a directory per log, with its summary.json: DIR/NAME/summary.json,
as in results/with-sunlight/live, or DIR/NAME/p1/summary.json, as
start-live.sh leaves them in runs. For a live log, window.json, next to
summary.json, tells which entries the run was to read. If DIR has a
missing.txt, with the name of a log that is not there and the reason on each
line, the logs it lists are printed under the table.

Example:

  cd results/with-sunlight/live && ../../../scripts/global-summary.py . > summary.txt
"""
import collections
import glob
import json
import os
import sys

# The columns after "ok %": key, heading, what is counted.
COLS = [
    ("untrusted", "untrusted", "lax509 with tesseract_roots: fail_root_not_trusted"),
    ("unlax", "-unlax", "lax509 accepts with tesseract_roots, unlax509 does not"),
    ("sunlight", "-sunl", "lax509 accepts with tesseract_roots, sunlight does not"),
    ("lax_og", "lax/og", "lax509 rejects with og_log_roots"),
    ("sl_og", "sunl/og", "sunlight rejects with og_log_roots"),
    ("noroot", "no-root", "lax509 with tesseract_roots: accepted only without the last certificate"),
    ("policy", "leaf", "fails a leaf check"),
]


def read(d):
    """Yields the name, the summary and the window, if any, of each log of d."""
    paths = glob.glob(os.path.join(d, "*", "p1", "summary.json")) or glob.glob(os.path.join(d, "*", "summary.json"))
    for p in sorted(paths):
        window = None
        w = os.path.join(os.path.dirname(p), "window.json")
        if os.path.exists(w):
            with open(w) as f:
                window = json.load(f)
        with open(p) as f:
            yield os.path.relpath(p, d).split(os.sep)[0], json.load(f), window


def count(summary, window):
    """Counts the entries of a summary for each column."""
    r = collections.Counter(entries=summary["entries"], ok=summary["all_ok"])
    r["window"] = window["to_index"] - window["from_index"] if window else summary["entries"]
    for name, bucket in summary["buckets"].items():
        n = bucket["count"]
        # A name is a list of "<validator>/<root set>=<outcome>", and
        # "policy=<codes>" for the entries that fail a leaf check.
        o = dict(part.split("=", 1) for part in name.split(" "))
        if "sunlight/og_log_roots" in o:
            r["with_sunlight"] = 1
        lax = o["lax509/tesseract_roots"]
        if lax.startswith("fail_root_not_trusted"):
            r["untrusted"] += n
        if lax.endswith("ok_without_root"):
            r["noroot"] += n
        if lax == "ok" and o["unlax509/tesseract_roots"] != "ok":
            r["unlax"] += n
        if lax == "ok" and o.get("sunlight/tesseract_roots", "ok") != "ok":
            r["sunlight"] += n
        if o["lax509/og_log_roots"] != "ok":
            r["lax_og"] += n
        if o.get("sunlight/og_log_roots", "ok") != "ok":
            r["sl_og"] += n
        if "policy" in o:
            r["policy"] += n
    return r


def cell(r, key):
    """Returns the count of a column, or - if the validator it is about did not run."""
    if key in ("sunlight", "sl_og") and not r["with_sunlight"]:
        return "-"
    return format(r[key], ",")


def line(name, kind, r, widths):
    # Rounded down: 100% is every entry.
    read_ = "%3d%%" % (100 * r["entries"] // r["window"]) if r["window"] else "100%"
    ok = "%7.3f" % (100 * r["ok"] / r["entries"]) if r["entries"] else "      -"
    cells = " ".join(cell(r, k).rjust(widths[k]) for k, _, _ in COLS)
    return "%-27s %-7s %4s %13s %7s %s" % (name, kind, read_, format(r["entries"], ","), ok, cells)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    rows, total, buckets = [], collections.Counter(), collections.Counter()
    since, chosen = set(), set()
    for name, summary, window in read(sys.argv[1]):
        if window:
            since.add(window["since"].replace("h0m0s", "h"))
            chosen.add(window["resolved_at"][:10])
        r = count(summary, window)
        rows.append((name, window["log"]["kind"] if window else "archive", r))
        total.update(r)
        for bucket, b in summary["buckets"].items():
            buckets[bucket] += b["count"]
    if not rows:
        sys.exit("no summary.json in the directories of %s" % sys.argv[1])

    if since:
        print("Live logs: for each log, the entries of the %s before its last entry, chosen on %s." % (" or ".join(sorted(since)), " or ".join(sorted(chosen))))
        print("Not the whole logs.")
        print()
    # Columns are as wide as their heading and their largest count.
    widths = {k: max([len(h), 7] + [len(cell(r, k)) for _, _, r in rows] + [len(cell(total, k))]) for k, h, _ in COLS}
    head = "%-27s %-7s %4s %13s %7s %s" % ("log", "kind", "read", "entries", "ok %", " ".join(h.rjust(widths[k]) for k, h, _ in COLS))
    print(head)
    print("-" * len(head))
    for name, kind, r in rows:
        print(line(name, kind, r, widths))
    print("-" * len(head))
    print(line("total, %d logs" % len(rows), "", total, widths))
    missing = os.path.join(sys.argv[1], "missing.txt")
    if os.path.exists(missing):
        print()
        print("Logs that are not in the table:")
        with open(missing) as f:
            for l in f:
                print("  " + l.rstrip())
    print()
    print("%-10s %s" % ("read", "share of the entries the run was to read that were read, rounded down"))
    print("%-10s %s" % ("ok %", "accepted by every validator with both root sets"))
    for _, heading, what in COLS:
        print("%-10s %s" % (heading, what))
    print()
    print("Combinations of outcomes, every log together:")
    for name, n in buckets.most_common():
        print()
        print("%13s entries" % format(n, ","))
        for part in name.split(" "):
            print("    " + part)


if __name__ == "__main__":
    main()
