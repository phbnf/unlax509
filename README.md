# unlax509

Measures what TesseraCT would stop accepting if it verified certificate chains
with Go's `crypto/x509` instead of its `lax509` fork.

It replays the entries of an archived RFC 6962 CT log (a
[ct-archive](https://github.com/geomys/ct-archive)) through three validators,
with two sets of trusted roots, and explains every rejection.

This is a one-off analysis tool. It is not product code.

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

The same-path check is the RFC 6962 requirement TesseraCT enforces: the
verified path must be the submitted chain, in order, plus a root if the
submitter left it out.

### Root sets

| Name | Trusted roots | Question |
|---|---|---|
| `argon_roots` | Every root the source log is known to have trusted: its `get-roots` response (`-argon-roots`), and the self-signed issuers of the archive | Is the chain itself still valid for this validator? |
| `tesseract_roots` | `get-roots` of a TesseraCT log (`-tesseract-roots`) | Would it be accepted with TesseraCT's roots? |

The archive is a source of roots because a log does not list the roots it has
stopped trusting, while its entries still use them. The self-signed issuers of
the archive are exactly the roots the entries use.

If a chain was recorded without its root, the validators complete it with one
of these roots, as the source log did. An entry with no issuer at all goes
through the same checks: a root certificate logged on its own is accepted if it
is one of these roots.

`ctgo` only runs with `argon_roots`.

### Outcomes

Each of `lax509` and `unlax509` gets one outcome per root set, named
`<validator>/<root set>`, such as `unlax509/tesseract_roots`. The outcome of
`ctgo` is named `ctgo/argon_roots`.

| Outcome | Meaning | Cause |
|---|---|---|
| `ok` | Verifies along the recorded path | |
| `ok_without_root` | Rejected as recorded, but verifies if the submitter leaves the last recorded certificate out: the root set holds another certificate for the same root, typically a re-issued one | Roots |
| `parse_error` | `crypto/x509` cannot parse the leaf or an intermediate | Library |
| `chain_invalid` | Does not verify, even with the roots of the source log | Library |
| `sig_check_limit` | Path building gave up after too many signature checks | Library |
| `not_same_path` | The certificates verify, but not in the recorded order | Chain |
| `root_unloadable` | `crypto/x509` cannot parse the recorded root, so TesseraCT cannot load it | Roots |
| `root_not_trusted` | The chain is valid, but the root its path ends at is not in the root set | Roots |
| `issuer_missing` | The archive lacks an issuer the entry references | Archive |

An `ok_without_root` result says why the chain is rejected as recorded in its
`with_root` field, and summaries put that reason first in the name of the
outcome: `not_same_path+ok_without_root`.

When an outcome is not `ok`, the tool also looks for any other path from the
leaf to the root set, through every issuer the log has ever recorded (`alt` in
the output). If one exists, the certificate could still be logged with another
chain. Summaries then add `+ok_with_other_chain` to the name of the outcome, as
in `root_not_trusted+ok_with_other_chain`: rejected as recorded, because its
root is not trusted, but accepted with another chain.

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
copies. Do not edit them: copy them again from a newer commit instead.

| Here | Source |
|---|---|
| `internal/lax509/` | `internal/lax509/{cert_pool,verify,x509}.go` of [transparency-dev/tesseract](https://github.com/transparency-dev/tesseract) at [`36e50a160bd58b2c6415658fffb900988fc15509`](https://github.com/transparency-dev/tesseract/tree/36e50a160bd58b2c6415658fffb900988fc15509/internal/lax509), unchanged. They are a fork of Go's `crypto/x509`: its license is in `internal/lax509/LICENSE` |
| `internal/relax/relax.go` | `internal/x509util/relax.go` of [transparency-dev/tesseract#557](https://github.com/transparency-dev/tesseract/pull/557) at [`e59405c16d3405ad68e37c54a6547c161a6eeea4`](https://github.com/transparency-dev/tesseract/blob/e59405c16d3405ad68e37c54a6547c161a6eeea4/internal/x509util/relax.go), with only the package name changed |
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
- `-max-tiles N`: only read `N` data tiles per zip, for smoke tests.
- `-cpuprofile FILE`: write a CPU profile.

Nearly all the time goes into signature checks, which `Verify` cannot skip. On
an idle 24-thread machine, with the three validators, `argon2026h1` goes at
about 850 entries per second, or 5 to 6 hours for a zip of 16.7M entries. With
`-shortcut` it is about 1,280 entries per second.

Zips are processed one at a time. A zip whose summary is already in `-out` is
skipped, so an interrupted run resumes where it stopped, losing at most one
zip. An output directory can only be reused with the same settings.

### How many times a chain is verified, and `-shortcut`

For each entry, `lax509` and `unlax509` each verify up to three times:

1. the recorded chain, trusting `argon_roots`;
2. the recorded chain, trusting `tesseract_roots`;
3. if 2 fails, the recorded chain without its last certificate, trusting
   `tesseract_roots`: `ok_without_root`.

`-shortcut` skips 2 when 1 passes with a path that ends at a root of `tesseract_roots`,
and reports `ok`: the same path is expected to be found again. That is about
two fifths of the work for most entries.

It is off by default because it is an assumption, not something the library
guarantees. One case where it does not hold is known and excluded: a leaf that
is itself a root of `tesseract_roots`, for which `Verify` returns the leaf alone. The
unit tests run every case both ways.

## Output

In `-out`:

| File | Content |
|---|---|
| `NNN.jsonl.gz` | One JSON record per entry on which the validators disagree, or that fails a leaf check. With `-detail=all`, one per entry that is not `ok` for every validator and root set |
| `NNN.summary.json` | Counts for one zip. Its presence marks the zip as done |
| `summary.json`, `summary.txt` | Counts for every zip in the directory, as JSON and as text. Rewritten after each zip, so a run can be stopped at any time. The text is also printed at the end |
| `roots-argon.json`, `roots-tesseract.json` | The `get-roots` responses used. Later runs in the same directory reuse them |
| `run.json` | The settings of the run |

A record:

```json
{
  "i": 1412563211,
  "leaf": "9f3c…",
  "chain": ["51aa…", "0c7e…"],
  "results": {
    "ctgo/argon_roots": {"r": "ok"},
    "lax509/argon_roots": {"r": "ok"},
    "lax509/tesseract_roots": {"r": "root_not_trusted", "err": "x509: certificate signed by unknown authority", "alt": ["9f3c…", "51ab…", "d2b8…"]},
    "unlax509/argon_roots": {"r": "ok"},
    "unlax509/tesseract_roots": {"r": "root_not_trusted", "err": "…", "alt": ["9f3c…", "51ab…", "d2b8…"]}
  },
  "root": {"sha256": "0c7e…", "subject": "CN=Example Root", "self_signed": true, "in_argon_get_roots": true, "in_tesseract": false}
}
```

`root` describes the last certificate the log recorded. `self_signed` is false
if the chain was recorded without its root. A result then has an `anchor`: the
root its accepted path ends at. `ok_without_root` results have one too, along
with `with_root`: the outcome of the chain as recorded, with its root.

Fingerprints are SHA-256 of the DER certificate, which is what crt.sh indexes:
`https://crt.sh/?sha256=<fingerprint>`. For a precertificate entry, `leaf` is
the precertificate as it was submitted.

The summaries count entries per bucket. A bucket is one combination of the
outcomes of every validator, so every entry is in exactly one bucket. Its name
lists the outcomes in order:

```
ctgo/argon_roots=ok lax509/argon_roots=ok lax509/tesseract_roots=ok unlax509/argon_roots=chain_invalid unlax509/tesseract_roots=chain_invalid
```

If the entries fail leaf checks, the name ends with their codes, as in
`policy=notafter_too_late+no_server_auth`. The buckets
to look for have `lax509/…=ok` with `unlax509/…` not `ok`: that is what
replacing lax509 would lose.

By default, an entry is detailed if a validator rejects it with `argon_roots`,
since the source log accepted it, or if `lax509` and `unlax509` give different
outcomes with `tesseract_roots`. So is an entry that fails a leaf check. The other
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

## Known limits

- The alternative path search only knows the issuers the source log recorded.
- `crypto/x509` rejects SHA-1 signatures and has no option to allow them, so
  every SHA-1 chain shows up as `unlax509/…=chain_invalid`.
- An archive only holds what the source log accepted. Chains that RFC 6962
  logs rejected are not covered.

## License

This repo is licensed under the Apache 2.0 license, see [LICENSE](./LICENSE) for
details.

`internal/lax509` is a fork of Go's `crypto/x509`, under Go's license: see
[internal/lax509/LICENSE](./internal/lax509/LICENSE).
