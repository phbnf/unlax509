# unlax509

Measures what TesseraCT would stop accepting if it verified certificate chains
with Go's `crypto/x509` instead of its `lax509` fork.

It replays the entries of an archived RFC 6962 CT log (a
[ct-archive](https://github.com/geomys/ct-archive)) through four validators,
with two sets of trusted roots, and explains every rejection. It can also read
the latest entries of a log that is still served: see
[Reading a live log](#reading-a-live-log).

This is a one-off analysis tool. It is not product code.

## Results

`results/` holds the output of the runs:

| Directory | Validators | What was read |
|---|---|---|
| [`results/with-sunlight/archives/`](#archives-with-sunlight) | `ctgo`, `lax509`, `unlax509`, `sunlight` | The archive of `argon2026h1`, every entry |
| [`results/with-sunlight/live/`](#live-logs-with-sunlight) | `lax509`, `unlax509`, `sunlight` | A week of the entries of 45 logs that are still served |
| [`results/no-sunlight/`](#archives-without-sunlight) | `ctgo`, `lax509`, `unlax509` | The archives of three logs, every entry, before the tool had the `sunlight` validator |

Each log has a directory. Start with its `summary.txt`: it counts the entries
by combination of outcomes. `summary.json` has the errors, the issuer chains
and an example for the combinations on which the validators disagree, and the
`NNN.jsonl.gz` files have one record per such entry. [Outcomes](#outcomes)
explains the names, and [Output](#output) the files.

There is no written analysis of them here yet.

### Archives, with sunlight

| Log | Operator | Entries | Accepted by every validator, with both root sets |
|---|---|---|---|
| [`argon2026h1`](results/with-sunlight/archives/argon2026h1/summary.txt) | Google | 2,807,501,296 | 92.2641% |

How it was made:

- With `scripts/start.sh` and its defaults, started on 30 November 2026, with
  go1.26.10: `run.json` has the settings.
- From the same archive, and with the same `og_log_roots` and
  `tesseract_roots`, as the replay of `argon2026h1` without `sunlight`, see
  below. Without the outcomes of `sunlight`, the counts are the ones of that
  replay.

### Live logs, with sunlight

`results/with-sunlight/live/` holds the output for the entries that 45 logs
took in during the week before 26 November 2026: 1,758,795,759 entries, of
which 94.2851% are accepted by every validator with both root sets. Each
directory has the name of the log in the log list, and the same files as
above, plus `window.json`, which tells the entries it covers. See [Reading a
live log](#reading-a-live-log).

[`results/with-sunlight/live/summary.txt`](results/with-sunlight/live/summary.txt)
has a line per log, and the combinations of outcomes of all the logs together.
It is the output of `scripts/global-summary.py results/with-sunlight/live`.

How they were made:

- With `scripts/start-live.sh`, started on 26 November 2026 with the tool at
  `8650e9cd`, go1.26.10, `-shortcut` and `-ctgo=false`: the validators are
  `lax509`, `unlax509` and `sunlight`.
- The logs are the ones that were `usable` in the log list that day, but for
  five. The three RFC 6962 logs of TrustAsia were not read. The results of
  `sectigo_elephant2026h2` and `sectigo_elephant2027h1` are incomplete, and
  left out: the log kept answering with errors.
- `og_log_roots`: the `get-roots` response of each log that day.
  `tesseract_roots`: the same 226 roots as for the archives.

### Archives, without sunlight

| Log | Operator | Entries | Accepted by every validator, with both root sets |
|---|---|---|---|
| [`argon2026h1`](results/no-sunlight/argon2026h1/summary.txt) | Google | 2,807,501,296 | 92.2642% |
| [`xenon2025h2`](results/no-sunlight/xenon2025h2/summary.txt) | Google | 2,623,434,829 | 89.6918% |
| [`tiger2026h1`](results/no-sunlight/tiger2026h1/summary.txt) | Sectigo | 2,002,576,673 | 99.6918% |

How they were made, in November 2026:

- With go1.26.10, `-shortcut`, and the defaults for everything else: `run.json`
  has the settings of each replay.
- The Google logs come from the archives in
  `archives.certificate.transparency.goog`, and `tiger2026h1` from the Internet
  Archive, where it is split in two: `ct_sectigo_tiger2026h1` up to zip 086,
  and `ct_sectigo_tiger2026h1_ext1` from zip 087. Its `run.json` only names
  the first.
- `xenon2025h2` was started with `scripts/start.sh`, and `tiger2026h1` with
  the commands of `scripts/start-tiger.sh`. `argon2026h1` came before these
  scripts: one process of 384 workers replayed its first 47 zips, then six
  processes of 64 workers, started by hand the way `start.sh` does, the
  other 121.
- `og_log_roots`: the archived Google logs no longer serve `get-roots`, so
  their roots are the ones of the next shards, `argon2026h2` and
  `xenon2026h2`. `tiger2026h1` still served its own. The self-signed issuers
  of each archive are added to them.
- `tesseract_roots`: the 226 roots that the TesseraCT log `plumbersarms2025h2`
  served, the same for the three logs.
- They were written with format 8 of this tool, then converted: see
  [Output written with format 8](#output-written-with-format-8), and the limit
  it mentions.
- Without the `sunlight` validator, which came later. A replay in one of
  these directories has to be given `-sunlight=false`.

## What it checks

For every entry of the archive, the chain is the leaf followed by the issuers
the source log recorded. RFC 6962 logs record the root they used, so the chain
normally ends with it.

### Validators

| Name | Parser | Chain verification |
|---|---|---|
| `ctgo` | certificate-transparency-go's x509 fork | `ctfe.ValidateChain`, imported from certificate-transparency-go v1.4.0. The reference: RFC 6962 logs run this code |
| `lax509` | `crypto/x509` | TesseraCT at [`36e50a16`](https://github.com/transparency-dev/tesseract/tree/36e50a160bd58b2c6415658fffb900988fc15509): `lax509.Verify`, SHA-1 signatures allowed, then the same-path check |
| `unlax509` | `crypto/x509` | The candidate: `crypto/x509`'s `Verify` on relaxed copies of the certificates, then the same-path check |
| `sunlight` | Its own | The chain verifier that [FiloSottile/sunlight#80](https://github.com/FiloSottile/sunlight/pull/80) gives Sunlight, in place of the one of certificate-transparency-go: `chain.Verifier`, copied at `7ed04559`. It verifies the chain it is given, without building a path |

`sunlight` is set up the way Sunlight sets it up for a log of TLS
certificates. Unlike the other validators, it then makes leaf checks itself:
the ServerAuth EKU, the `NotAfter` interval of the log, and a precertificate
where one is expected. It also blocks the keys that Sunlight blocks by
default, which are the ones `crypto/x509` and TesseraCT block. It runs with
this tool's Go, 1.26.10, while Sunlight requires Go 1.27.

The same-path check is the RFC 6962 requirement TesseraCT enforces: the
verified path must be the submitted chain, in order, plus a root if the
submitter left it out.

### Root sets

| Name | Trusted roots | Question |
|---|---|---|
| `og_log_roots` | Every root the source log, the original one, is known to have trusted: its `get-roots` response (`-og-log-roots`), and the self-signed issuers of the archive | Is the chain itself still valid for this validator? |
| `tesseract_roots` | `get-roots` of a TesseraCT log (`-tesseract-roots`) | Would it be accepted with TesseraCT's roots? |

The archive is a source of roots because a log does not list the roots it has
stopped trusting, while its entries still use them. The self-signed issuers of
the archive are exactly the roots the entries use.

A log that is archived may no longer serve `get-roots`. `-og-log-roots` can
then point to a log of the same operator that still does, such as the next
shard: the roots that only the archived log trusted come from its archive.

If a chain was recorded without its root, the validators complete it with one
of these roots, as the source log did. An entry with no issuer at all goes
through the same checks: a root certificate logged on its own is accepted if it
is one of these roots.

`ctgo` only runs with `og_log_roots`. `sunlight` runs with both sets.

### Outcomes

Each of `lax509`, `unlax509` and `sunlight` gets one outcome per root set,
named `<validator>/<root set>`, such as `unlax509/tesseract_roots`. The
outcome of `ctgo` is named `ctgo/og_log_roots`.

An outcome is `ok` if the chain is accepted as the log recorded it. Otherwise
it starts with the reason the recorded chain is rejected:

| Reason | Meaning | Cause |
|---|---|---|
| `fail_parse_error` | `crypto/x509` cannot parse the leaf or an intermediate | Library |
| `fail_chain_invalid` | Does not verify, even with the roots of the source log | Library |
| `fail_sig_check_limit` | Path building gave up after too many signature checks | Library |
| `fail_path_mismatch` | The certificate verifies, but along a path that is not the recorded chain. TesseraCT only accepts the submitted chain | Chain |
| `fail_root_unloadable` | `crypto/x509` cannot parse the recorded root, so TesseraCT cannot load it | Roots |
| `fail_root_not_trusted` | The chain is valid, but the root its path ends at is not in the root set | Roots |
| `fail_issuer_missing` | The archive lacks an issuer the entry references | Archive |

The tool then tries other ways to get the certificate accepted. The name of
the outcome lists them after a colon, in the order they are tried, each with
`ok_` or `fail_`:

| Attempt | What is tried | Root sets |
|---|---|---|
| `without_root` | The recorded chain without its last certificate, as a submitter that leaves the root out would send it. It works when the root set holds another certificate for the same root, typically a re-issued one. Nothing is tried after it if it works | `tesseract_roots` |
| `with_other_chain` | Any path from the leaf to the root set, through every issuer the log has ever recorded (`alt` in the output). If one exists, the certificate could still be logged, with another chain | both |

For example, with `tesseract_roots`:

| Outcome | Meaning |
|---|---|
| `ok` | Accepted as recorded |
| `fail_path_mismatch:ok_without_root` | Rejected as recorded, accepted if the submitter leaves the root out |
| `fail_path_mismatch:fail_without_root+ok_with_other_chain` | Leaving the root out does not help, but another chain is accepted |
| `fail_root_not_trusted:fail_without_root+fail_with_other_chain` | No chain the tool can build is accepted |

Only what is tried is listed:

- With `og_log_roots`, the last certificate is never left out: outcomes read
  `fail_chain_invalid:ok_with_other_chain` or
  `fail_chain_invalid:fail_with_other_chain`.
- An entry the log recorded no issuer for has no last certificate to leave
  out, and one whose root cannot be loaded gains nothing from it.
- Nothing is tried after `fail_parse_error` and `fail_issuer_missing`.
- `ctgo` is only given the recorded chain: its outcome is `ok` or a reason.
- `sunlight` builds no path, so no other chain is looked for: with
  `tesseract_roots`, its outcomes read `fail_unknown_root:ok_without_root` or
  `fail_unknown_root:fail_without_root`, and with `og_log_roots`, `ok` or a
  reason. Its reasons are its own: the ones that the [documentation of the
  package](internal/sunlight/chain/doc.go) lists, such as `unknown-root`,
  written `fail_unknown_root`.

`sunlight` and TesseraCT treat differently a chain that ends with a
certificate that is not trusted, when another certificate of the same root is:
one with the same name and key, typically a re-issued one. TesseraCT only
accepts the chain without its last certificate, which is
`fail_path_mismatch:ok_without_root`. `sunlight` verifies the last certificate
as an intermediate that the trusted one signed, and accepts the chain if it
passes the checks of an intermediate. Many do not. For example, the chains of
`argon2026h1` that end with the certificate of GlobalSign Root CA that is
signed with MD5 are `fail_unsupported_sigalg:ok_without_root`.

"Path" and "chain" are different things here. The path of
`fail_path_mismatch` is what the validator finds with the certificates of the
recorded chain and the trusted roots, which is all TesseraCT has. The other
chain of `with_other_chain` comes from the search this tool adds, through
every issuer of the log: TesseraCT would not find it by itself.

In records, a result holds the reason in `r`. A result accepted without the
root has `ok_without_root` there, and the reason the chain is rejected as
recorded in `with_root`.

The checks TesseraCT runs on the leaf before verifying the chain are reported
separately, as `policy`. A failure does not stop the rest of the diagnosis.

| Code | Leaf check that fails |
|---|---|
| `notafter_too_early` | NotAfter is before the temporal interval of the log |
| `notafter_too_late` | NotAfter is after the temporal interval of the log |
| `no_server_auth` | The leaf has no ServerAuth EKU, see `-require-server-auth` |
| `bad_ct_poison` | The CT poison extension is not critical, or not an ASN.1 NULL |
| `cert_precert_mismatch` | A precertificate logged as a certificate, or the reverse |

## Where the code under test comes from

`internal/` here cannot import TesseraCT's `internal/` packages, so it holds
copies. It also holds a copy of a package of Sunlight, which requires a newer
Go than the one this tool has to run with. Do not edit them: copy them again
from a newer commit instead.

| Here | Source |
|---|---|
| `internal/lax509/` | `internal/lax509/{cert_pool,verify,x509}.go` of [transparency-dev/tesseract](https://github.com/transparency-dev/tesseract) at [`36e50a160bd58b2c6415658fffb900988fc15509`](https://github.com/transparency-dev/tesseract/tree/36e50a160bd58b2c6415658fffb900988fc15509/internal/lax509), unchanged. They are a fork of Go's `crypto/x509`: its license is in `internal/lax509/LICENSE` |
| `internal/relax/relax.go` | `internal/x509util/relax.go` of [transparency-dev/tesseract#557](https://github.com/transparency-dev/tesseract/pull/557) at [`e59405c16d3405ad68e37c54a6547c161a6eeea4`](https://github.com/transparency-dev/tesseract/blob/e59405c16d3405ad68e37c54a6547c161a6eeea4/internal/x509util/relax.go), with only the package name changed |
| `internal/sunlight/chain/` | `chain/{certificate,chain,doc,roots,signature}.go` of [FiloSottile/sunlight#80](https://github.com/FiloSottile/sunlight/pull/80) at [`7ed04559135e6e5ef0470c181df96d30f688c65c`](https://github.com/FiloSottile/sunlight/tree/7ed04559135e6e5ef0470c181df96d30f688c65c/chain), unchanged, without their tests. The license of Sunlight is in `internal/sunlight/LICENSE` |
| `laxEngine`, `unlaxEngine`, `classify`, `chainsEquivalent` in `diagnose.go` | Re-implement how `internal/ct/chain_validation.go` calls the above at those two commits: which certificates go in which pool, the verification options, and the same-path check. Not a copy |

`crypto/x509` is what is being tested, so the Go version matters. The tool
refuses to run with anything but go1.26.10, the toolchain TesseraCT pins,
unless `-expect-go` says otherwise.

## Running it

```sh
GOTOOLCHAIN=go1.26.10 go run . -zips 0,84,167 -max-tiles 100 -out /tmp/unlax509-trial
```

By default it reads `argon2026h1` from the public bucket
`archives.certificate.transparency.goog` over HTTP range requests, without
downloading the zips, and takes the TesseraCT roots from `plumbersarms2025h2`.
`-archive` also accepts a local directory of zips.

Useful flags:

- `-zips`: `all`, or numbers and ranges such as `0,84,160-167`.
- `-workers`: entries verified in parallel. Defaults to the number of CPUs.
- `-sample-per-class N`: only diagnose `N` entries per zip for each (issuer
  chain, leaf signature algorithm, certificate or precertificate), plus
  `-sample-fraction` of the rest. Much faster, and enough to find failures that
  depend on the issuer chain. Which `N` entries get picked depends on timing.
- `-shortcut`: see below.
- `-detail=all`: write a record, and list the issuer chain, of every entry that
  is not accepted everywhere. By default, only of the entries on which the
  validators disagree.
- `-ctgo=false`: skip the certificate-transparency-go reference, which is about
  a quarter of the work.
- `-sunlight=false`: skip the `sunlight` validator.
- `-max-tiles N`: only read `N` data tiles per zip, for smoke tests.
- `-cpuprofile FILE`: write a CPU profile.

Nearly all the time goes into signature checks, which `Verify` cannot skip. On
an idle 24-thread machine, with `ctgo`, `lax509` and `unlax509`, `argon2026h1` goes at
about 850 entries per second, or 5 to 6 hours for a zip of 16.7M entries. With
`-shortcut` it is about 1,280 entries per second.

Zips are processed one at a time. A zip whose summary is already in `-out` is
skipped, so an interrupted run resumes where it stopped, losing at most one
zip. An output directory can only be reused with the same settings.

### How many times a chain is verified, and `-shortcut`

For each entry, `lax509` and `unlax509` each verify up to three times:

1. the recorded chain, trusting `og_log_roots`;
2. the recorded chain, trusting `tesseract_roots`;
3. if 2 fails, the recorded chain without its last certificate, trusting
   `tesseract_roots`: the `without_root` attempt.

`-shortcut` skips 2 when 1 passes with a path that ends at a root of `tesseract_roots`,
and reports `ok`: the same path is expected to be found again. That is about
two fifths of the work for most entries.

`sunlight` verifies the recorded chain once with each root set, and without
its last certificate if it rejects it with `tesseract_roots`. `-shortcut`
skips the verification with `tesseract_roots` when the one with
`og_log_roots` passes and ends at a root of `tesseract_roots`.

It is off by default because it is an assumption, not something the library
guarantees. One case where it does not hold is known and excluded: a leaf that
is itself a root of `tesseract_roots`, for which `Verify` returns the leaf alone. The
unit tests run every case both ways.

### Replaying a whole log on a large machine

One process does not use all the CPUs of a large machine: on 384 vCPUs,
`argon2026h1` went about four times faster with six processes of 64 workers
than with one process of 384. `scripts/` holds what splits a replay:

| Script | What it does |
|---|---|
| `start.sh NAME ARCHIVE ROOTS_LOG [PROCESSES] [WORKERS]` | Starts the replay of one log in `runs/NAME`, with several processes that each take their share of the zips, in random order. Run again after a stop, it resumes. It always passes `-shortcut` |
| `total.sh NAME` | Adds up the zips that are done in `runs/NAME`, and prints the summary. It can run while the replay does |
| `start-tiger.sh` | Starts the replay of Sectigo's `tiger2026h1`, which `start.sh` cannot start: the commands are written out, for a log that is archived elsewhere and in two parts |
| `start-live.sh [PROCESSES] [WORKERS]` | Starts the analysis of the last week of every usable log of the log list, see [Reading a live log](#reading-a-live-log) |
| `global-summary.py DIR` | Adds up the results of the logs that have a directory in `DIR`, such as `results/with-sunlight/live`, and prints a table with a line per log |

They run from the directory they are in, and expect two files next to them:
the binary, built with `go build`, and `roots-tesseract.json`, the `get-roots`
response of a TesseraCT log, such as the one in `results/`.

```sh
./start.sh xenon2025h2 eu1/xenon2025h2 eu1/xenon2026h2
./total.sh xenon2025h2
```

`ARCHIVE` and `ROOTS_LOG` are paths of Google logs: `start.sh` reads the
archive from `archives.certificate.transparency.goog`, and the roots from
`ct.googleapis.com`. A log archived elsewhere has to be started by hand: one
process per share of the zips, each with its own `-out` and a copy of the two
roots files in it. `start-tiger.sh` does that for `tiger2026h1`, and can be
adapted to another log.

## Reading a live log

With `-log`, the tool reads a log that is still served instead of an archive,
and only its latest entries:

```sh
GOTOOLCHAIN=go1.26.10 go run . -log https://tiger2027h1.ct.sectigo.com/ -since 1h -zips all -out /tmp/unlax509-live
```

`-log` takes the URL of a log of Google's log list: the `url` of an RFC 6962
log, which is read with `get-entries`, or the `monitoring_url` of a static
log, which is read from its data tiles. `-list-logs` prints the name, the URL
and the kind of the logs that are `usable`. The log list, `-log-list`, also
tells the range of `NotAfter` the log accepts, and where its `get-roots` is.

Which entries are read:

- `-since`, a week by default: the entries that are at most that much older
  than the last entry of the log, by the timestamps the log gave them.
- They are chosen once. The tool reads the size of the log, looks for the
  first entry with a binary search, and writes the range to `window.json` in
  `-out`. Later runs in that directory read the same entries, whatever the log
  has become.
- The range ends with the last entry the log had. It starts with a data tile,
  the one before the first tile that starts in the period: timestamps do not
  strictly grow with the index, so the start is only exact to a tile or two.

The entries are processed in chunks, numbered like the zips of an archive:
chunk `N` holds the entries that zip `N` of an archive of the log would. What
is said of zips holds for chunks: `-zips` selects them, their files are named
`NNN.jsonl.gz` and `NNN.summary.json`, and a chunk that has a summary is
skipped. `-print-chunks` chooses the entries, prints the numbers of their
chunks, and stops.

With `get-entries`, every entry comes with its whole chain: about 6.5 kB per
entry before compression, against less than 1 kB in an archive.

### Load on the log

A log that is still served has other clients. The tool limits what it asks of
it, and slows down when the log says so:

- `-fetchers`, 8 by default: the number of requests to the log in flight.
- `-max-entries-per-second`, 2000 by default: the rate entries are read at,
  whatever the number of entries the log returns per request. 0 is no limit.
- When the log answers 429 or a 5xx status, or does not answer within two
  minutes, every request to it waits: for as long as the log asks with
  `Retry-After`, otherwise for a second, then two, and so on up to two
  minutes. The rate halves each time, down to 32 entries per second. So it
  is for any status that is not an answer to the request, such as the 409
  that the front end of a log returned now and then: only 400, 401, 403, 404
  and 410 are taken as the log's last word.
- After a wait, requests are sent one per second at first. The rate comes back
  a tenth of `-max-entries-per-second` at a time, once the log has answered
  for a minute without asking to slow down.
- A request that the log refuses for half an hour is given up on, and the run
  stops. Run again, it resumes with the chunk it was reading.

The requests of a tile are computed from the size of the log, never guessed:
for a static log, the full tile or the partial tile the log serves at that
size, and for an RFC 6962 log, `get-entries` requests that start at multiples
of 256, where logs that align their answers end them. A static log is read
with the tile fetcher of [torchwood](https://filippo.io/torchwood), and an
RFC 6962 log with the client of certificate-transparency-go. Their requests go
through the limits above.

What differs from an archive:

| | Archive | Live log |
|---|---|---|
| `og_log_roots` | `get-roots`, and the self-signed issuers of the archive | `get-roots` only: a live log does not list its issuers. A chain whose root the log no longer lists is `fail_root_not_trusted` with `og_log_roots` |
| `with_other_chain` | Searches through every issuer of the log | Searches through the issuers of the entries the process has read. An entry it finds no other chain for is diagnosed again once its chunk is read, so that the order of the entries does not matter. An issuer that only appears in entries the process does not read is still missed |

As with an archive, nothing is verified cryptographically: neither the
checkpoint of the log nor the inclusion of its entries.

`scripts/start-live.sh` runs this on every log that is `usable` in the log
list, each in `runs/NAME`, where `NAME` is the name of the log in the list:

```sh
SKIP="trustasia_hetu2027 trustasia_log2026a trustasia_log2026b" ./start-live.sh
./total.sh google_plumbersarms2027h1
```

It downloads the log list once, chooses the entries of each log, then gives
each log one process, 24 logs at a time by default. A log only gets the
requests of that process, within the limits of [Load on the
log](#load-on-the-log), and the process reads the whole week, a chunk after
the other: the search for another chain goes through the issuers of the
chunks read so far.

- `SKIP` leaves logs out: here, the RFC 6962 logs of TrustAsia.
- `RATE` is the `-max-entries-per-second` of RFC 6962 logs, 2000 by default,
  and `RATE_STATIC` the one of static logs, which have none by default.
  At 2000 entries per second, a log that took in 160 million entries in a
  week takes 22 hours.
- `RATES` gives some logs their own rate, as in
  `RATES="cloudflare_nimbus2027=2000"`. A rate above what a log accepts is
  slower than one below it: the log is asked again after every wait, and
  refuses again.
- `SINCE` and `FETCHERS` set `-since` and `-fetchers`.

Run again, it resumes: it does the chunks that are not done, with the entries
chosen the first time.

A static log only holds the chains that its own validator accepted. In a
TesseraCT log, `lax509` accepts every entry by construction: what such a run
shows is what `unlax509` rejects of what TesseraCT accepts today.

## Output

In `-out`:

| File | Content |
|---|---|
| `NNN.jsonl.gz` | One JSON record per entry on which the validators disagree, or that fails a leaf check. With `-detail=all`, one per entry that is not `ok` for every validator and root set |
| `NNN.summary.json` | Counts for one zip. Its presence marks the zip as done |
| `summary.json`, `summary.txt` | Counts for every zip in the directory, as JSON and as text. Rewritten after each zip, so a run can be stopped at any time. The text is also printed at the end |
| `roots-og-log.json`, `roots-tesseract.json` | The `get-roots` responses used. Later runs in the same directory reuse them |
| `run.json` | The settings of the run, with the version of the output format as `summary-format` |
| `window.json` | With `-log`: the log, as the log list describes it, and the entries the run covers |

A record:

```json
{
  "i": 1412563211,
  "leaf": "9f3c…",
  "chain": ["51aa…", "0c7e…"],
  "results": {
    "ctgo/og_log_roots": {"r": "ok"},
    "lax509/og_log_roots": {"r": "ok"},
    "lax509/tesseract_roots": {"r": "fail_root_not_trusted", "err": "x509: certificate signed by unknown authority", "alt": ["9f3c…", "51ab…", "d2b8…"]},
    "unlax509/og_log_roots": {"r": "ok"},
    "unlax509/tesseract_roots": {"r": "fail_root_not_trusted", "err": "…", "alt": ["9f3c…", "51ab…", "d2b8…"]}
  },
  "root": {"sha256": "0c7e…", "subject": "CN=Example Root", "self_signed": true, "in_og_log_get_roots": true, "in_tesseract": false}
}
```

`root` describes the last certificate the log recorded. `self_signed` is false
if the chain was recorded without its root. A result then has an `anchor`: the
root its accepted path ends at. `ok_without_root` results have one too, along
with `with_root`: the reason the chain is rejected as recorded, with its root.

Fingerprints are SHA-256 of the DER certificate, which is what crt.sh indexes:
`https://crt.sh/?sha256=<fingerprint>`. For a precertificate entry, `leaf` is
the precertificate as it was submitted.

The summaries count entries per bucket. A bucket is one combination of the
outcomes of every validator, so every entry is in exactly one bucket. Its name
lists the outcomes in order:

```
ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok unlax509/og_log_roots=fail_chain_invalid:fail_with_other_chain unlax509/tesseract_roots=fail_chain_invalid:fail_without_root+fail_with_other_chain
```

If the entries fail leaf checks, the name ends with their codes, as in
`policy=notafter_too_late+no_server_auth`. The buckets
to look for have `lax509/…=ok` with `unlax509/…` not `ok`: that is what
replacing lax509 would lose.

By default, an entry is detailed if a validator rejects it with `og_log_roots`,
since the source log accepted it, or if `lax509` and `unlax509` give different
outcomes with `tesseract_roots`, or if `sunlight` rejects with
`tesseract_roots` what `lax509` accepts with them. So is an entry that fails
a leaf check. The other
entries are only counted: their bucket has a `count` and nothing else, and they
get no record. `-detail=all` details every entry that is not accepted
everywhere.

The buckets of detailed entries count their errors under `errors`, as
`<validator>/<root set>: <error>`, and list their distinct issuer chains under
`chains`, most frequent first:

```json
{
  "count": 29332,
  "intermediates": [{"sha256": "1dfc…", "crtsh": "https://crt.sh/?sha256=1dfc…"}, {"sha256": "76b2…", "crtsh": "…"}],
  "root": {"sha256": "b41b…", "crtsh": "https://crt.sh/?sha256=b41b…"},
  "example": {"i": 1409286152, "leaf": "5e0d…", "…": "…"},
  "example_crtsh": "https://crt.sh/?sha256=5e0d…"
}
```

Chrome's Merge Delay Monitor signs each of its precertificates with a new
precertificate signing certificate, which makes thousands of chains that only
differ by it. Summaries leave these certificates out: the entries are grouped
by the rest of their chain, in an item that has `unlisted_pre_issuers: true`.
Records are complete: their `chain` has the certificate, and `pre_issuer` tells
that it starts with a precertificate signing certificate.

`count` entries have the issuer chain made of `intermediates` and `root`.
`root` is missing if the chain was recorded without one. `example` is the
record of one of these entries, the one with the lowest index: its leaf is its
own.

## Output written with format 8

Until format 9, things had other names, and nothing else differed:

| Format 8 | Now |
|---|---|
| `argon_roots`, `-argon-roots`, `roots-argon.json`, `in_argon_get_roots` | `og_log_roots`, `-og-log-roots`, `roots-og-log.json`, `in_og_log_get_roots` |
| `not_same_path` | `fail_path_mismatch` |
| other reasons, such as `chain_invalid` | the same with `fail_` in front |
| `<reason>+ok_without_root` | `<reason>:ok_without_root` |
| `<reason>+ok_with_other_chain` | `<reason>:fail_without_root+ok_with_other_chain`, or `<reason>:ok_with_other_chain` with `og_log_roots` |
| `<reason>` | `<reason>:fail_without_root+fail_with_other_chain`, or `<reason>:fail_with_other_chain` with `og_log_roots` |

Logs that were replayed with format 8 do not have to be replayed again:

```sh
GOTOOLCHAIN=go1.26.10 go run . -convert-format8 OLD_DIR -out NEW_DIR
```

`OLD_DIR` is only read. `NEW_DIR` gets what the current version would have
written: the records and the summary of each zip under their new names, the
totals added up again and checked against the old ones, and `run.json`. The
directories of a run split over several processes (`p1`, `p2`, …) are
converted too. Logs such as `run.log` are copied as they are, old names
included.

One thing cannot be recovered. An entry the log recorded no issuer for has no
`without_root` attempt, see above, and format 8 did not tell. In a bucket that
only holds a count, the conversion assumes that every entry has issuers, so
such an entry is counted under a name with `fail_without_root`. Buckets with
records are checked: the conversion stops if one holds such an entry.

## Known limits

- The alternative path search only knows the issuers the source log recorded,
  and for a live log, the ones of the entries that were read.
- `crypto/x509` rejects SHA-1 signatures and has no option to allow them, so
  every SHA-1 chain shows up as `unlax509/…=fail_chain_invalid:…`.
- When the search for another chain gives up after too many signature checks,
  the outcome says `fail_with_other_chain`, and the result has an `alt_err`.
- An archive only holds what the source log accepted. Chains that RFC 6962
  logs rejected are not covered.

## License

This repo is licensed under the Apache 2.0 license, see [LICENSE](./LICENSE) for
details.

`internal/lax509` is a fork of Go's `crypto/x509`, under Go's license: see
[internal/lax509/LICENSE](./internal/lax509/LICENSE).

`internal/sunlight` is a copy of a package of Sunlight, under Sunlight's
license: see [internal/sunlight/LICENSE](./internal/sunlight/LICENSE).
