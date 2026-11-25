// Copyright 2026 The Tessera authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// testEntry is an entry to store in a data tile.
type testEntry struct {
	leaf    []byte
	precert bool
	chain   [][]byte
	// timestamp defaults to testTimestamp.
	timestamp uint64
}

const testTimestamp = 1700000000000

func buildTile(entries []testEntry) []byte {
	b := &cryptobyte.Builder{}
	for _, e := range entries {
		if e.timestamp == 0 {
			e.timestamp = testTimestamp
		}
		b.AddUint64(e.timestamp)
		if e.precert {
			b.AddUint16(1)
			b.AddBytes(make([]byte, sha256.Size)) // issuer_key_hash
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("tbs")) })
		} else {
			b.AddUint16(0)
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.leaf) })
		}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // extensions
		if e.precert {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.leaf) })
		}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, c := range e.chain {
				fp := sha256.Sum256(c)
				b.AddBytes(fp[:])
			}
		})
	}
	return b.BytesOrPanic()
}

// buildZip returns a zip with the given members, deflated.
func buildZip(t *testing.T, members map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range members {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseTile(t *testing.T) {
	issuer, root := []byte("issuer"), []byte("root")
	tile := buildTile([]testEntry{
		{leaf: []byte("certificate"), chain: [][]byte{issuer, root}},
		{leaf: []byte("precertificate"), precert: true, chain: [][]byte{root}},
		{leaf: []byte("self-signed")},
	})

	got, err := parseTile(tile, 512)
	if err != nil {
		t.Fatalf("parseTile() err = %v", err)
	}

	want := []entry{
		{index: 512, timestamp: testTimestamp, leaf: []byte("certificate"), chain: [][sha256.Size]byte{sha256.Sum256(issuer), sha256.Sum256(root)}},
		{index: 513, timestamp: testTimestamp, precert: true, leaf: []byte("precertificate"), chain: [][sha256.Size]byte{sha256.Sum256(root)}},
		{index: 514, timestamp: testTimestamp, leaf: []byte("self-signed")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseTile() = %+v, want %+v", got, want)
	}
}

func TestParseTileErrors(t *testing.T) {
	valid := buildTile([]testEntry{{leaf: []byte("certificate"), chain: [][]byte{[]byte("root")}}})
	unknownType := bytes.Clone(valid)
	unknownType[9] = 7

	for _, tc := range []struct {
		name string
		tile []byte
		want string
	}{
		{name: "truncated", tile: valid[:len(valid)-1], want: "truncated chain fingerprints"},
		{name: "unknown entry type", tile: unknownType, want: "unknown entry type 7"},
		{name: "trailing bytes", tile: append(bytes.Clone(valid), 0), want: "truncated header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseTile(tc.tile, 0); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parseTile() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestDataTileIndex(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   int64
		wantOK bool
	}{
		{name: "tile/data/000", want: 0, wantOK: true},
		{name: "tile/data/x005/x505/024", want: 5505024, wantOK: true},
		{name: "tile/data/x010/x966/801.p/240", want: 10966801, wantOK: true},
		{name: "tile/0/x005/x505/024"},
		{name: "tile/data/x005/505/024"},
		{name: "tile/data/24"},
		{name: "issuer/abcd"},
	} {
		got, ok := dataTileIndex(tc.name)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("dataTileIndex(%q) = %d, %v, want %d, %v", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestListZips(t *testing.T) {
	for _, tc := range []struct {
		spec    string
		want    []string
		wantErr bool
	}{
		{spec: "0", want: []string{"000.zip"}},
		{spec: "0, 84,166-167", want: []string{"000.zip", "084.zip", "166.zip", "167.zip"}},
		{spec: "3-1", wantErr: true},
		{spec: "x", wantErr: true},
	} {
		got, err := listZips(context.Background(), t.TempDir(), tc.spec)
		if (err != nil) != tc.wantErr || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("listZips(%q) = %v, %v, want %v, error: %v", tc.spec, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestListAllZips(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"001.zip", "000.zip", "checkpoint", "0000.zip"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := listZips(context.Background(), dir, "all")

	if want := []string{"000.zip", "001.zip"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("listZips(all) = %v, %v, want %v", got, err, want)
	}
}

// serveBytes serves data at every path, with support for Range requests.
func serveBytes(t *testing.T, data []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRangeReader(t *testing.T) {
	data := make([]byte, 10_000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	srv := serveBytes(t, data)
	r, err := newRangeReader(context.Background(), srv.URL+"/000.zip", rangeOpts{blockSize: 256, readahead: 2})
	if err != nil {
		t.Fatalf("newRangeReader() err = %v", err)
	}

	for _, tc := range []struct {
		off, n  int64
		wantEOF bool
	}{
		{off: 0, n: 10},
		{off: 250, n: 20},      // across two blocks
		{off: 9_000, n: 1_000}, // up to the end
		{off: 0, n: 10_000},    // everything, evicting blocks on the way
		{off: 3, n: 1},         // an evicted block, again
		{off: 9_990, n: 20, wantEOF: true},
		{off: 20_000, n: 1, wantEOF: true},
	} {
		got := make([]byte, tc.n)
		n, err := r.ReadAt(got, tc.off)
		want := data[min(tc.off, int64(len(data))):min(tc.off+tc.n, int64(len(data)))]
		if !bytes.Equal(got[:n], want) {
			t.Errorf("ReadAt(%d bytes at %d) read %d bytes that differ from the source", tc.n, tc.off, n)
		}
		if tc.wantEOF != (err == io.EOF) || (!tc.wantEOF && err != nil) {
			t.Errorf("ReadAt(%d bytes at %d) err = %v, want EOF: %v", tc.n, tc.off, err, tc.wantEOF)
		}
	}
}

func TestOpenZipOverHTTP(t *testing.T) {
	payload := bytes.Repeat([]byte("static-ct "), 5_000)
	srv := serveBytes(t, buildZip(t, map[string][]byte{"tile/data/000": payload}))

	z, err := openZip(context.Background(), srv.URL, "000.zip", rangeOpts{blockSize: 512, readahead: 1})
	if err != nil {
		t.Fatalf("openZip() err = %v", err)
	}
	defer z.Close()
	got, err := z.read("tile/data/000")

	if err != nil || !bytes.Equal(got, payload) {
		t.Errorf("read() = %d bytes, %v, want the %d bytes stored", len(got), err, len(payload))
	}
}

func TestDataTilesPrefersFullTiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "000.zip"), buildZip(t, map[string][]byte{
		"tile/data/000":       nil,
		"tile/data/000.p/12":  nil,
		"tile/data/001.p/200": nil,
		"tile/0/000":          nil,
	}), 0o644); err != nil {
		t.Fatal(err)
	}
	z, err := openZip(context.Background(), dir, "000.zip", rangeOpts{})
	if err != nil {
		t.Fatalf("openZip() err = %v", err)
	}
	defer z.Close()

	got := map[string]bool{}
	for _, f := range z.dataTiles() {
		got[f.Name] = true
	}

	if want := map[string]bool{"tile/data/000": true, "tile/data/001.p/200": true}; !reflect.DeepEqual(got, want) {
		t.Errorf("dataTiles() = %v, want %v", got, want)
	}
}

func getRootsJSON(t *testing.T, roots ...[]byte) []byte {
	t.Helper()
	var resp getRootsResponse
	for _, r := range roots {
		resp.Certificates = append(resp.Certificates, base64.StdEncoding.EncodeToString(r))
	}
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readRecords(t *testing.T, path string) []record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []record
	dec := json.NewDecoder(gz)
	for dec.More() {
		var r record
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// TestRun replays a small archive end to end: two zips, with entries that are
// accepted everywhere, and entries whose root TesseraCT does not trust.
func TestRun(t *testing.T) {
	trusted := newRoot(t, "Trusted Root")
	untrusted := newRoot(t, "Untrusted Root")
	ca := newCA(t, trusted, "Issuing CA")
	untrustedCA := newCA(t, untrusted, "Untrusted Issuing CA")
	issuers := map[string][]byte{}
	for _, c := range []*testCert{trusted, untrusted, ca, untrustedCA} {
		issuers[fmt.Sprintf("issuer/%x", sha256.Sum256(c.der))] = c.der
	}
	logMeta := []byte(`{"description": "Test log", "url": "https://log.example/"}`)

	good := func() testEntry { return testEntry{leaf: newLeaf(t, ca), chain: ders(ca, trusted)} }
	precert := testEntry{
		leaf: newLeaf(t, ca, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, ctPoison)
		}),
		precert: true,
		chain:   ders(ca, trusted),
	}
	badRoot := func() testEntry { return testEntry{leaf: newLeaf(t, untrustedCA), chain: ders(untrustedCA, untrusted)} }

	archive := t.TempDir()
	for name, tiles := range map[string]map[string][]byte{
		"000.zip": {
			"tile/data/000":     buildTile([]testEntry{good(), precert, badRoot()}),
			"tile/data/001.p/2": buildTile([]testEntry{good(), badRoot()}),
			"tile/0/000":        []byte("hashes"),
			"checkpoint":        []byte("checkpoint"),
		},
		"001.zip": {
			"tile/data/x001/000.p/1": buildTile([]testEntry{good()}),
		},
	} {
		members := map[string][]byte{"log.v3.json": logMeta}
		for k, v := range issuers {
			members[k] = v
		}
		for k, v := range tiles {
			members[k] = v
		}
		if err := os.WriteFile(filepath.Join(archive, name), buildZip(t, members), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rootsDir := t.TempDir()
	ogLogRoots, tesseractRoots := filepath.Join(rootsDir, "og-log.json"), filepath.Join(rootsDir, "tesseract.json")
	if err := os.WriteFile(ogLogRoots, getRootsJSON(t, trusted.der, untrusted.der), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tesseractRoots, getRootsJSON(t, trusted.der), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cfg := &config{
		archive:        archive,
		zips:           "all",
		out:            out,
		workers:        3,
		ogLogRoots:     ogLogRoots,
		tesseractRoots: tesseractRoots,
		ctgo:           true,
		serverAuth:     true,
		detail:         detailAll,
	}

	if err := run(context.Background(), cfg); err != nil {
		t.Fatalf("run() err = %v", err)
	}

	total, err := readSummary(filepath.Join(out, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := total.Zips, []string{"000.zip", "001.zip"}; !reflect.DeepEqual(got, want) {
		t.Errorf("zips = %v, want %v", got, want)
	}
	if total.Entries != 6 || total.Diagnosed != 6 || total.Skipped != 0 || total.AllOK != 4 {
		t.Errorf("entries, diagnosed, skipped, all OK = %d, %d, %d, %d, want 6, 6, 0, 4", total.Entries, total.Diagnosed, total.Skipped, total.AllOK)
	}
	allOKName := "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok unlax509/og_log_roots=ok unlax509/tesseract_roots=ok"
	notTrustedName := "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=fail_root_not_trusted:fail_without_root+fail_with_other_chain unlax509/og_log_roots=ok unlax509/tesseract_roots=fail_root_not_trusted:fail_without_root+fail_with_other_chain"
	if len(total.Buckets) != 2 {
		t.Errorf("buckets = %v, want 2", total.Buckets)
	}
	// Entries accepted everywhere are only counted.
	if b := total.Buckets[allOKName]; b == nil || b.Count != 4 || len(b.Chains) != 0 || len(b.Errors) != 0 {
		t.Errorf("bucket %q = %+v, want 4 entries and no detail", allOKName, b)
	}
	if b := total.Buckets[notTrustedName]; b == nil || b.Count != 2 || b.DistinctChains != 1 || len(b.Chains) != 1 || b.Chains[0].Count != 2 {
		t.Errorf("bucket %q = %+v, want 2 entries sharing 1 issuer chain", notTrustedName, b)
	} else {
		wantErrors := map[string]int64{
			"lax509/tesseract_roots: x509: certificate signed by unknown authority":   2,
			"unlax509/tesseract_roots: x509: certificate signed by unknown authority": 2,
		}
		if !reflect.DeepEqual(b.Errors, wantErrors) {
			t.Errorf("errors = %v, want %v", b.Errors, wantErrors)
		}
		// The example is the entry with the lowest index: the third of the
		// first tile.
		c := b.Chains[0]
		if got := c.Example.Index; got != 2 {
			t.Errorf("example index = %d, want 2", got)
		}
		// What the two entries share: the issuer chain.
		if want := []certRef{newCertRef(fpOf(untrustedCA.der))}; !reflect.DeepEqual(c.Intermediates, want) {
			t.Errorf("intermediates = %v, want %v", c.Intermediates, want)
		}
		if want := newCertRef(fpOf(untrusted.der)); c.Root == nil || *c.Root != want {
			t.Errorf("root = %v, want %v", c.Root, want)
		}
		if want := "https://crt.sh/?sha256=" + c.Example.Leaf; c.ExampleCrtSh != want {
			t.Errorf("example link = %q, want %q", c.ExampleCrtSh, want)
		}
	}

	records := readRecords(t, filepath.Join(out, "000.jsonl.gz"))
	gotIndexes := map[int64]bool{}
	for _, r := range records {
		gotIndexes[r.Index] = true
		if r.Root == nil || r.Root.InTesseract || !r.Root.InOGLogGetRoots || r.Root.Subject != "CN=Untrusted Root" {
			t.Errorf("record %d root = %+v, want the untrusted root", r.Index, r.Root)
		}
	}
	// The third entry of tile 0, and the second of tile 1.
	if want := map[int64]bool{2: true, 257: true}; !reflect.DeepEqual(gotIndexes, want) {
		t.Errorf("recorded entries = %v, want %v", gotIndexes, want)
	}
	if records := readRecords(t, filepath.Join(out, "001.jsonl.gz")); len(records) != 0 {
		t.Errorf("001.zip has %d records, want none", len(records))
	}

	t.Run("resuming skips the zips already done", func(t *testing.T) {
		// The archive is gone: a zip that is processed again fails.
		resumed := *cfg
		resumed.archive = t.TempDir()
		resumed.zips = "0-1"

		if err := run(context.Background(), &resumed); err == nil || !strings.Contains(err.Error(), "other settings") {
			t.Fatalf("run() with another archive err = %v, want a settings mismatch", err)
		}
		if err := os.Rename(archive, archive+".moved"); err != nil {
			t.Fatal(err)
		}
		resumed.archive = archive
		if err := run(context.Background(), &resumed); err != nil {
			t.Fatalf("run() over finished zips err = %v", err)
		}
		again, err := readSummary(filepath.Join(out, "summary.json"))
		if err != nil {
			t.Fatal(err)
		}
		if again.Entries != 6 || again.AllOK != 4 {
			t.Errorf("entries, all OK after resuming = %d, %d, want 6, 4", again.Entries, again.AllOK)
		}
	})
}

func TestRunChecksGoVersion(t *testing.T) {
	err := run(context.Background(), &config{expectGo: "go0.0", workers: 1, out: t.TempDir()})

	if err == nil || !strings.Contains(err.Error(), "GOTOOLCHAIN=go0.0") {
		t.Errorf("run() err = %v, want it to ask for GOTOOLCHAIN=go0.0", err)
	}
}

func TestSummaryMerge(t *testing.T) {
	rec := func(index int64, chain string, reason string) *record {
		return &record{Index: index, Leaf: "leaf", Chain: []string{chain}, Results: map[string]result{"unlax509/og_log_roots": {Reason: reason, Err: "boom"}}}
	}
	a, b := newSummary(), newSummary()
	a.Zips, b.Zips = []string{"001.zip"}, []string{"000.zip"}
	a.add(rec(10, "chain-1", reasonChainInvalid), true)
	a.add(rec(11, "chain-2", reasonChainInvalid), true)
	a.add(rec(12, "chain-1", reasonOK), false)
	b.add(rec(3, "chain-1", reasonChainInvalid), true)
	b.add(rec(4, "chain-1", reasonChainInvalid), true)

	// Through files, as run does.
	dir := t.TempDir()
	total := newSummary()
	for i, s := range []*summary{a, b} {
		path := filepath.Join(dir, fmt.Sprintf("%d.json", i))
		if err := s.write(path); err != nil {
			t.Fatal(err)
		}
		read, err := readSummary(path)
		if err != nil {
			t.Fatal(err)
		}
		total.merge(read)
	}
	total.finalize()

	if got, want := total.Zips, []string{"000.zip", "001.zip"}; !reflect.DeepEqual(got, want) {
		t.Errorf("zips = %v, want %v", got, want)
	}
	if total.Diagnosed != 5 || total.AllOK != 1 {
		t.Errorf("diagnosed, all OK = %d, %d, want 5, 1", total.Diagnosed, total.AllOK)
	}
	if ok := total.Buckets["unlax509/og_log_roots=ok"]; ok == nil || ok.Count != 1 || len(ok.Chains) != 0 {
		t.Errorf("bucket of the accepted entries = %+v, want 1 entry and no chain", ok)
	}
	bk := total.Buckets["unlax509/og_log_roots=fail_chain_invalid:fail_with_other_chain"]
	if bk == nil || bk.Count != 4 || bk.Errors["unlax509/og_log_roots: boom"] != 4 || len(bk.Chains) != 2 {
		t.Fatalf("bucket = %+v, want 4 entries, 4 errors, 2 chains", bk)
	}
	// Most frequent chain first, with its lowest index as the example.
	if c := bk.Chains[0]; c.Count != 3 || c.Example.Index != 3 || c.Example.Chain[0] != "chain-1" {
		t.Errorf("first chain = %d entries, example %+v, want 3 entries of chain-1, example 3", c.Count, c.Example)
	}
	// Nothing tells that the last certificate of these chains is a root.
	if c := bk.Chains[0]; c.Root != nil || !reflect.DeepEqual(c.Intermediates, []certRef{newCertRef("chain-1")}) {
		t.Errorf("first chain = root %v, intermediates %v, want no root and chain-1", c.Root, c.Intermediates)
	}
	if c := bk.Chains[1]; c.Count != 1 || c.Example.Index != 11 {
		t.Errorf("second chain = %d entries, example %d, want 1 entry, example 11", c.Count, c.Example.Index)
	}
}

func TestRecordNamesOutcomes(t *testing.T) {
	r := &record{
		Chain:  []string{"intermediate", "root"},
		Policy: []string{policyNotAfterTooLate, policyNoServerAuth},
		Results: map[string]result{
			"ctgo/og_log_roots":        {Reason: reasonOK},
			"lax509/tesseract_roots":   {Reason: reasonOKWithoutRoot, WithRoot: reasonPathMismatch},
			"unlax509/og_log_roots":    {Reason: reasonChainInvalid, Err: "boom"},
			"unlax509/tesseract_roots": {Reason: reasonRootNotTrusted, Err: "unknown authority", Alt: []string{"leaf", "root"}},
		},
	}

	wantName := "ctgo/og_log_roots=ok lax509/tesseract_roots=fail_path_mismatch:ok_without_root unlax509/og_log_roots=fail_chain_invalid:fail_with_other_chain unlax509/tesseract_roots=fail_root_not_trusted:fail_without_root+ok_with_other_chain policy=notafter_too_late+no_server_auth"
	if got := r.name(); got != wantName {
		t.Errorf("name() = %q, want %q", got, wantName)
	}
	wantErrors := []string{"unlax509/og_log_roots: boom", "unlax509/tesseract_roots: unknown authority"}
	if got := r.errors(); !reflect.DeepEqual(got, wantErrors) {
		t.Errorf("errors() = %q, want %q", got, wantErrors)
	}
}

func TestOutcome(t *testing.T) {
	alt := []string{"leaf", "root"}
	for _, tc := range []struct {
		desc      string
		key       string
		r         result
		noIssuers bool
		want      string
	}{
		{desc: "accepted", key: "lax509/tesseract_roots", r: result{Reason: reasonOK}, want: "ok"},
		{desc: "accepted without the root", key: "lax509/tesseract_roots", r: result{Reason: reasonOKWithoutRoot, WithRoot: reasonPathMismatch}, want: "fail_path_mismatch:ok_without_root"},
		{desc: "another chain", key: "lax509/tesseract_roots", r: result{Reason: reasonRootNotTrusted, Alt: alt}, want: "fail_root_not_trusted:fail_without_root+ok_with_other_chain"},
		{desc: "nothing works", key: "unlax509/tesseract_roots", r: result{Reason: reasonChainInvalid}, want: "fail_chain_invalid:fail_without_root+fail_with_other_chain"},
		{desc: "search for another chain gave up", key: "unlax509/tesseract_roots", r: result{Reason: reasonChainInvalid, AltErr: reasonSigCheckLimit}, want: "fail_chain_invalid:fail_without_root+fail_with_other_chain"},
		{desc: "og_log_roots: the root is never left out", key: "unlax509/og_log_roots", r: result{Reason: reasonPathMismatch, Alt: alt}, want: "fail_path_mismatch:ok_with_other_chain"},
		{desc: "og_log_roots: nothing works", key: "unlax509/og_log_roots", r: result{Reason: reasonChainInvalid}, want: "fail_chain_invalid:fail_with_other_chain"},
		{desc: "no issuer: no root to leave out", key: "lax509/tesseract_roots", r: result{Reason: reasonRootNotTrusted}, noIssuers: true, want: "fail_root_not_trusted:fail_with_other_chain"},
		{desc: "unloadable root: not tried without it", key: "lax509/tesseract_roots", r: result{Reason: reasonRootUnloadable, Alt: alt}, want: "fail_root_unloadable:ok_with_other_chain"},
		{desc: "parse error: nothing is tried", key: "lax509/tesseract_roots", r: result{Reason: reasonParseError}, want: "fail_parse_error"},
		{desc: "missing issuer: nothing is tried", key: "unlax509/og_log_roots", r: result{Reason: reasonIssuerMissing}, want: "fail_issuer_missing"},
		{desc: "ctgo: one attempt", key: keyCTGo, r: result{Reason: reasonPathMismatch}, want: "fail_path_mismatch"},
		{desc: "ctgo: accepted", key: keyCTGo, r: result{Reason: reasonOK}, want: "ok"},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			if got := outcome(tc.key, tc.r, !tc.noIssuers); got != tc.want {
				t.Errorf("outcome(%q, %+v, %t) = %q, want %q", tc.key, tc.r, !tc.noIssuers, got, tc.want)
			}
		})
	}
}

func TestSummaryGroupsMergeDelayMonitorPreIssuers(t *testing.T) {
	rec := func(index int64, preIssuer bool, chain ...string) *record {
		return &record{
			Index:     index,
			Leaf:      fmt.Sprintf("leaf-%d", index),
			Chain:     chain,
			PreIssuer: preIssuer,
			Results:   map[string]result{"unlax509/og_log_roots": {Reason: reasonChainInvalid}},
			Root:      &lastInfo{SelfSigned: true},
		}
	}
	s := newSummary()
	// Merge Delay Monitor signs each precertificate with a new certificate.
	s.add(rec(5, true, "pre-issuer-1", "intermediate", mergeDelayMonitorRoot), true)
	s.add(rec(3, true, "pre-issuer-2", "intermediate", mergeDelayMonitorRoot), true)
	s.add(rec(4, true, "pre-issuer-3", "intermediate", mergeDelayMonitorRoot), true)
	s.add(rec(1, false, "intermediate", mergeDelayMonitorRoot), true)
	// Other CAs keep their precertificate signing certificates listed.
	s.add(rec(6, true, "pre-issuer-4", "ca", "root"), true)
	s.add(rec(7, true, "pre-issuer-5", "ca", "root"), true)

	// Through a file, and merged twice, as run does with several zips.
	path := filepath.Join(t.TempDir(), "summary.json")
	if err := s.write(path); err != nil {
		t.Fatal(err)
	}
	total := newSummary()
	for range 2 {
		read, err := readSummary(path)
		if err != nil {
			t.Fatal(err)
		}
		total.merge(read)
	}
	total.finalize()

	b := total.Buckets["unlax509/og_log_roots=fail_chain_invalid:fail_with_other_chain"]
	if b == nil || b.Count != 12 || len(b.Chains) != 4 {
		t.Fatalf("bucket = %+v, want 12 entries and 4 chains", b)
	}
	mdmRoot := newCertRef(mergeDelayMonitorRoot)
	for i, want := range []struct {
		count         int64
		unlisted      bool
		intermediates []certRef
		root          certRef
		example       int64
	}{
		{count: 6, unlisted: true, intermediates: []certRef{newCertRef("intermediate")}, root: mdmRoot, example: 3},
		{count: 2, intermediates: []certRef{newCertRef("intermediate")}, root: mdmRoot, example: 1},
		{count: 2, intermediates: []certRef{newCertRef("pre-issuer-4"), newCertRef("ca")}, root: newCertRef("root"), example: 6},
		{count: 2, intermediates: []certRef{newCertRef("pre-issuer-5"), newCertRef("ca")}, root: newCertRef("root"), example: 7},
	} {
		c := b.Chains[i]
		if c.Count != want.count || c.UnlistedPreIssuers != want.unlisted || !reflect.DeepEqual(c.Intermediates, want.intermediates) || c.Root == nil || *c.Root != want.root || c.Example.Index != want.example {
			t.Errorf("chain %d = %d entries, unlisted pre-issuers: %v, intermediates %v, root %v, example %d, want %+v", i, c.Count, c.UnlistedPreIssuers, c.Intermediates, c.Root, c.Example.Index, want)
		}
	}
}

// writeArchiveZip writes a zip of a test archive, with the issuers of the log
// and the given members.
func writeArchiveZip(t *testing.T, dir, name string, issuers []*testCert, tiles map[string][]byte) {
	t.Helper()
	members := map[string][]byte{"log.v3.json": []byte(`{"description": "Test log", "url": "https://log.example/"}`)}
	for _, c := range issuers {
		members[fmt.Sprintf("issuer/%x", sha256.Sum256(c.der))] = c.der
	}
	for k, v := range tiles {
		members[k] = v
	}
	if err := os.WriteFile(filepath.Join(dir, name), buildZip(t, members), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestRunDetailsDisagreements checks that, by default, only the entries on
// which the validators disagree get a record and have their chain listed.
func TestRunDetailsDisagreements(t *testing.T) {
	trusted := newRoot(t, "Trusted Root")
	untrusted := newRoot(t, "Untrusted Root")
	ca := newCA(t, trusted, "Issuing CA")
	untrustedCA := newCA(t, untrusted, "Untrusted Issuing CA")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := issue(t, trusted, rsaKey, caTemplate("RSA CA"))
	sha1Leaf := newLeaf(t, rsaCA, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA })
	archive := t.TempDir()
	writeArchiveZip(t, archive, "000.zip", []*testCert{trusted, untrusted, ca, untrustedCA, rsaCA}, map[string][]byte{
		"tile/data/000.p/3": buildTile([]testEntry{
			{leaf: newLeaf(t, ca), chain: ders(ca, trusted)},
			{leaf: newLeaf(t, untrustedCA), chain: ders(untrustedCA, untrusted)},
			{leaf: sha1Leaf, chain: ders(rsaCA, trusted)},
		}),
	})
	rootsDir := t.TempDir()
	ogLogRoots, tesseractRoots := filepath.Join(rootsDir, "og-log.json"), filepath.Join(rootsDir, "tesseract.json")
	if err := os.WriteFile(ogLogRoots, getRootsJSON(t, trusted.der, untrusted.der), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tesseractRoots, getRootsJSON(t, trusted.der), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cfg := &config{
		archive:        archive,
		zips:           "0",
		out:            out,
		workers:        2,
		ogLogRoots:     ogLogRoots,
		tesseractRoots: tesseractRoots,
		ctgo:           true,
		serverAuth:     true,
		detail:         detailDisagreements,
	}

	if err := run(context.Background(), cfg); err != nil {
		t.Fatalf("run() err = %v", err)
	}

	total, err := readSummary(filepath.Join(out, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if total.Diagnosed != 3 || total.AllOK != 1 || len(total.Buckets) != 3 {
		t.Errorf("diagnosed, all OK, buckets = %d, %d, %d, want 3, 1, 3", total.Diagnosed, total.AllOK, len(total.Buckets))
	}
	// Entries on which the validators agree are only counted.
	for _, name := range []string{
		"ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok unlax509/og_log_roots=ok unlax509/tesseract_roots=ok",
		"ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=fail_root_not_trusted:fail_without_root+fail_with_other_chain unlax509/og_log_roots=ok unlax509/tesseract_roots=fail_root_not_trusted:fail_without_root+fail_with_other_chain",
	} {
		if b := total.Buckets[name]; b == nil || b.Count != 1 || b.DistinctChains != 0 || len(b.Chains) != 0 || len(b.Errors) != 0 {
			t.Errorf("bucket %q = %+v, want 1 entry and no detail", name, b)
		}
	}
	disagreement := "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok unlax509/og_log_roots=fail_chain_invalid:fail_with_other_chain unlax509/tesseract_roots=fail_chain_invalid:fail_without_root+fail_with_other_chain"
	if b := total.Buckets[disagreement]; b == nil || b.Count != 1 || b.DistinctChains != 1 || len(b.Chains) != 1 || len(b.Errors) != 2 {
		t.Errorf("bucket %q = %+v, want 1 entry, 1 chain and 2 errors", disagreement, b)
	}
	records := readRecords(t, filepath.Join(out, "000.jsonl.gz"))
	if len(records) != 1 || records[0].Index != 2 || records[0].Leaf != fpOf(sha1Leaf) {
		t.Errorf("records = %+v, want only the entry with a SHA-1 signature", records)
	}
}

func TestRecordDetailed(t *testing.T) {
	ok := result{Reason: reasonOK}
	notTrusted := result{Reason: reasonRootNotTrusted}
	invalid := result{Reason: reasonChainInvalid}
	parseError := result{Reason: reasonParseError}
	results := func(ctgo, laxOGLog, laxTesseract, unlaxOGLog, unlaxTesseract result) map[string]result {
		return map[string]result{
			"ctgo/og_log_roots":        ctgo,
			"lax509/og_log_roots":      laxOGLog,
			"lax509/tesseract_roots":   laxTesseract,
			"unlax509/og_log_roots":    unlaxOGLog,
			"unlax509/tesseract_roots": unlaxTesseract,
		}
	}
	for _, tc := range []struct {
		name string
		r    *record
		// want is whether the entry is detailed when only disagreements
		// are, wantAll when every entry that is not accepted is.
		want, wantAll bool
	}{
		{
			name: "accepted everywhere",
			r:    &record{Results: results(ok, ok, ok, ok, ok)},
		},
		{
			name:    "lax509 and unlax509 agree that the root is not trusted",
			r:       &record{Results: results(ok, ok, notTrusted, ok, notTrusted)},
			wantAll: true,
		},
		{
			name:    "unlax509 rejects what lax509 accepts",
			r:       &record{Results: results(ok, ok, ok, invalid, invalid)},
			want:    true,
			wantAll: true,
		},
		{
			name:    "only lax509 finds another path",
			r:       &record{Results: results(ok, ok, result{Reason: reasonRootNotTrusted, Alt: []string{"leaf", "root"}}, ok, notTrusted)},
			want:    true,
			wantAll: true,
		},
		{
			name:    "lax509 and unlax509 reject what certificate-transparency-go accepts",
			r:       &record{Results: results(ok, parseError, parseError, parseError, parseError)},
			want:    true,
			wantAll: true,
		},
		{
			name:    "rejected by every validator with the roots of the source log",
			r:       &record{Results: results(invalid, invalid, invalid, invalid, invalid)},
			want:    true,
			wantAll: true,
		},
		{
			name: "rejected with the roots of the source log, without certificate-transparency-go",
			r: &record{Results: map[string]result{
				"lax509/og_log_roots":      parseError,
				"lax509/tesseract_roots":   parseError,
				"unlax509/og_log_roots":    parseError,
				"unlax509/tesseract_roots": parseError,
			}},
			want:    true,
			wantAll: true,
		},
		{
			name:    "accepted, but fails a leaf check",
			r:       &record{Results: results(ok, ok, ok, ok, ok), Policy: []string{policyNoServerAuth}},
			want:    true,
			wantAll: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.detailed(false); got != tc.want {
				t.Errorf("detailed(false) = %v, want %v", got, tc.want)
			}
			if got := tc.r.detailed(true); got != tc.wantAll {
				t.Errorf("detailed(true) = %v, want %v", got, tc.wantAll)
			}
		})
	}
}

// TestRunKeepsTotalUpToDate checks that the total covers the zips that are
// done when a run stops before the end.
func TestRunKeepsTotalUpToDate(t *testing.T) {
	root := newRoot(t, "Root")
	archive := t.TempDir()
	writeArchiveZip(t, archive, "000.zip", []*testCert{root}, map[string][]byte{
		"tile/data/000.p/1": buildTile([]testEntry{{leaf: newLeaf(t, root), chain: ders(root)}}),
	})
	roots := filepath.Join(t.TempDir(), "roots.json")
	if err := os.WriteFile(roots, getRootsJSON(t, root.der), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	cfg := &config{
		archive:        archive,
		zips:           "0,1", // 001.zip does not exist.
		out:            out,
		workers:        1,
		ogLogRoots:     roots,
		tesseractRoots: roots,
		ctgo:           true,
		serverAuth:     true,
		detail:         detailDisagreements,
	}

	if err := run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "001.zip") {
		t.Fatalf("run() err = %v, want it to fail on 001.zip", err)
	}

	total, err := readSummary(filepath.Join(out, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"000.zip"}; !reflect.DeepEqual(total.Zips, want) || total.Entries != 1 || total.AllOK != 1 {
		t.Errorf("total = zips %v, %d entries, %d accepted everywhere, want %v, 1, 1", total.Zips, total.Entries, total.AllOK, want)
	}
	text, err := os.ReadFile(filepath.Join(out, "summary.txt"))
	if err != nil || !strings.Contains(string(text), "zips: 1, entries: 1,") {
		t.Errorf("summary.txt = %q, %v, want the counts of one zip", text, err)
	}
}
