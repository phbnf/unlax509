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
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/time/rate"
)

func TestDataTilePath(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{n: 0, want: "tile/data/000"},
		{n: 999, want: "tile/data/999"},
		{n: 1000, want: "tile/data/x001/000"},
		{n: 5505024, want: "tile/data/x005/x505/024"},
	} {
		got := dataTilePath(tc.n)
		if got != tc.want {
			t.Errorf("dataTilePath(%d) = %q, want %q", tc.n, got, tc.want)
		}
		if n, ok := dataTileIndex(got); !ok || n != tc.n {
			t.Errorf("dataTileIndex(%q) = %d, %v, want %d", got, n, ok, tc.n)
		}
	}
}

func TestParseLogList(t *testing.T) {
	list := `{"operators": [
	  {"name": "A", "logs": [
	    {"name": "a_rfc", "description": "A RFC", "url": "https://a.example/rfc/", "state": {"usable": {"timestamp": "2026-01-01T00:00:00Z"}},
	     "temporal_interval": {"start_inclusive": "2027-01-01T00:00:00Z", "end_exclusive": "2027-07-01T00:00:00Z"}},
	    {"name": "a_readonly", "url": "https://a.example/readonly", "state": {"readonly": {}}},
	    {"name": "a_retired", "url": "https://a.example/retired/", "state": {"retired": {}}}],
	   "tiled_logs": [
	    {"name": "a_static", "submission_url": "https://submit.a.example/", "monitoring_url": "https://mon.a.example/", "state": {"usable": {}}},
	    {"name": "a_qualified", "submission_url": "https://submit.a.example/q/", "monitoring_url": "https://mon.a.example/q/", "state": {"qualified": {}}}]},
	  {"name": "B", "tiled_logs": [
	    {"submission_url": "https://b.example/2027h1/", "monitoring_url": "https://Mon.b.example/2027h1/", "state": {"usable": {}}}]}
	]}`

	logs, err := parseLogList([]byte(list))
	if err != nil {
		t.Fatalf("parseLogList() err = %v", err)
	}

	interval := &temporalInterval{
		StartInclusive: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		EndExclusive:   time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC),
	}
	wantUsable := []listedLog{
		{Name: "a_rfc", Description: "A RFC", Kind: kindRFC6962, URL: "https://a.example/rfc/", State: "usable", TemporalInterval: interval},
		{Name: "a_static", Kind: kindStatic, URL: "https://mon.a.example/", SubmissionURL: "https://submit.a.example/", State: "usable"},
		// A log without a name is named after its URL.
		{Name: "mon.b.example_2027h1", Kind: kindStatic, URL: "https://Mon.b.example/2027h1/", SubmissionURL: "https://b.example/2027h1/", State: "usable"},
	}
	if got := usableLogs(logs); !reflect.DeepEqual(got, wantUsable) {
		t.Errorf("usableLogs() = %+v, want %+v", got, wantUsable)
	}
	if got, want := wantUsable[0].getRootsURL(), "https://a.example/rfc/ct/v1/get-roots"; got != want {
		t.Errorf("getRootsURL() of an RFC 6962 log = %q, want %q", got, want)
	}
	if got, want := wantUsable[1].getRootsURL(), "https://submit.a.example/ct/v1/get-roots"; got != want {
		t.Errorf("getRootsURL() of a static log = %q, want %q", got, want)
	}

	// -log finds a log whatever its state, with or without the last slash.
	for _, u := range []string{"https://a.example/readonly", "https://a.example/readonly/"} {
		if l, err := findLog(logs, u); err != nil || l.Name != "a_readonly" || l.State != "readonly" {
			t.Errorf("findLog(%q) = %+v, %v, want the read-only log", u, l, err)
		}
	}
	// A static log is not read from its submission URL.
	if l, err := findLog(logs, "https://submit.a.example/"); err == nil {
		t.Errorf("findLog(submission URL) = %+v, want an error", l)
	}
}

func TestListLogs(t *testing.T) {
	_, staticURL, rfcURL, logList := newFakeLog(t, nil)
	// Only the RFC 6962 log of the list is usable.
	var out strings.Builder

	if err := listLogs(context.Background(), logList, &out); err != nil {
		t.Fatalf("listLogs() err = %v", err)
	}

	if got, want := out.String(), "test_rfc6962 "+rfcURL+" rfc6962\n"; got != want {
		t.Errorf("listLogs() printed %q, want %q, without %s", got, want, staticURL)
	}
}

// memLog is a live log that only has timestamps.
type memLog struct {
	timestamps []uint64
	tiles      int
}

func (l *memLog) size(context.Context) (int64, error) { return int64(len(l.timestamps)), nil }

func (l *memLog) tile(_ context.Context, n, end int64) ([]entry, map[[sha256.Size]byte][]byte, error) {
	l.tiles++
	var out []entry
	for i := n * entriesPerTile; i < min((n+1)*entriesPerTile, end); i++ {
		out = append(out, entry{index: i, timestamp: l.timestamps[i]})
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("no entry in tile %d below %d", n, end)
	}
	return out, nil, nil
}

func (l *memLog) timestamp(ctx context.Context, i, size int64) (uint64, error) {
	entries, _, err := l.tile(ctx, i/entriesPerTile, size)
	if err != nil {
		return 0, err
	}
	return entries[i%entriesPerTile].timestamp, nil
}

func (l *memLog) issuer(context.Context, [sha256.Size]byte) ([]byte, error) {
	return nil, errors.New("no issuer")
}

func TestFindWindow(t *testing.T) {
	// An entry per second.
	everySecond := func(n int) []uint64 {
		out := make([]uint64, n)
		for i := range out {
			out[i] = testTimestamp + uint64(i)*1000
		}
		return out
	}
	at := func(seconds int) time.Time {
		return time.UnixMilli(testTimestamp).Add(time.Duration(seconds) * time.Second).UTC()
	}
	for _, tc := range []struct {
		name       string
		timestamps []uint64
		since      time.Duration
		wantFrom   int64
		wantFromAt time.Time
		wantNewest time.Time
		wantChunks []int
	}{
		{
			// The window starts at second 699, in the tile of entries 512
			// to 767: that tile is read whole.
			name:       "starts in the middle of a tile",
			timestamps: everySecond(1000),
			since:      300 * time.Second,
			wantFrom:   512,
			wantFromAt: at(512),
			wantNewest: at(999),
			wantChunks: []int{0},
		},
		{
			name:       "starts with a tile",
			timestamps: everySecond(1000),
			since:      231 * time.Second,
			wantFrom:   512,
			wantFromAt: at(512),
			wantNewest: at(999),
			wantChunks: []int{0},
		},
		{
			name:       "longer than the log",
			timestamps: everySecond(1000),
			since:      time.Hour,
			wantFrom:   0,
			wantFromAt: at(0),
			wantNewest: at(999),
			wantChunks: []int{0},
		},
		{
			name:       "shorter than the last tile",
			timestamps: everySecond(1000),
			since:      time.Second,
			wantFrom:   768,
			wantFromAt: at(768),
			wantNewest: at(999),
			wantChunks: []int{0},
		},
		{
			name:       "ends with a full tile",
			timestamps: everySecond(1024),
			since:      10 * time.Second,
			wantFrom:   768,
			wantFromAt: at(768),
			wantNewest: at(1023),
			wantChunks: []int{0},
		},
		{
			name:       "one entry",
			timestamps: everySecond(1),
			since:      time.Hour,
			wantFromAt: at(0),
			wantNewest: at(0),
			wantChunks: []int{0},
		},
		{
			name:  "empty log",
			since: time.Hour,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &memLog{timestamps: tc.timestamps}

			w, err := findWindow(context.Background(), l, tc.since)
			if err != nil {
				t.Fatalf("findWindow() err = %v", err)
			}

			size := int64(len(tc.timestamps))
			if w.FromIndex != tc.wantFrom || w.ToIndex != size || w.TreeSize != size {
				t.Errorf("window = entries %d to %d of %d, want %d to %d of %d", w.FromIndex, w.ToIndex, w.TreeSize, tc.wantFrom, size, size)
			}
			if !w.FromEntry.Equal(tc.wantFromAt) || !w.NewestEntry.Equal(tc.wantNewest) {
				t.Errorf("window = from %s to %s, want from %s to %s", w.FromEntry, w.NewestEntry, tc.wantFromAt, tc.wantNewest)
			}
			if w.Since != tc.since.String() {
				t.Errorf("since = %q, want %q", w.Since, tc.since)
			}
			if got := w.chunks(); !reflect.DeepEqual(got, tc.wantChunks) {
				t.Errorf("chunks() = %v, want %v", got, tc.wantChunks)
			}
			// A binary search, not a scan: 4 tiles at most here.
			if l.tiles > 5 {
				t.Errorf("read %d tiles, want at most 5", l.tiles)
			}
		})
	}
}

func TestWindowChunks(t *testing.T) {
	const chunk = tilesPerChunk * entriesPerTile
	// From two tiles before the end of chunk 1, to 100 entries into chunk 3.
	w := &window{FromIndex: 2*chunk - 2*entriesPerTile, ToIndex: 3*chunk + 100}

	if got, want := w.chunks(), []int{1, 2, 3}; !reflect.DeepEqual(got, want) {
		t.Errorf("chunks() = %v, want %v", got, want)
	}
	for _, tc := range []struct {
		n         int
		wantFirst int64
		wantCount int
	}{
		{n: 0, wantFirst: 2*tilesPerChunk - 2, wantCount: 0},
		{n: 1, wantFirst: 2*tilesPerChunk - 2, wantCount: 2},
		{n: 2, wantFirst: 2 * tilesPerChunk, wantCount: tilesPerChunk},
		// The last tile is partial.
		{n: 3, wantFirst: 3 * tilesPerChunk, wantCount: 1},
		{n: 4, wantFirst: 4 * tilesPerChunk, wantCount: 0},
	} {
		first, count := w.chunkTiles(tc.n)
		if count != tc.wantCount || (count > 0 && first != tc.wantFirst) {
			t.Errorf("chunkTiles(%d) = %d, %d, want %d, %d", tc.n, first, count, tc.wantFirst, tc.wantCount)
		}
	}
	for _, tc := range []struct {
		spec    string
		want    []string
		wantErr bool
	}{
		{spec: "all", want: []string{"001.zip", "002.zip", "003.zip"}},
		{spec: "2-3", want: []string{"002.zip", "003.zip"}},
		{spec: "0", wantErr: true},
		{spec: "3,4", wantErr: true},
	} {
		got, err := w.zips(context.Background(), tc.spec)
		if (err != nil) != tc.wantErr || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("zips(%q) = %v, %v, want %v, error: %v", tc.spec, got, err, tc.want, tc.wantErr)
		}
	}
	if got := (&window{}).chunks(); len(got) != 0 {
		t.Errorf("chunks() of an empty window = %v, want none", got)
	}
}

// fakeLog serves the same entries as a static log under /static/, with its
// get-roots under /submit/, and as an RFC 6962 log under /rfc/.
type fakeLog struct {
	entries []testEntry
	roots   [][]byte
	// served is the number of entries the log has, of entries.
	served atomic.Int64
	// maxGetEntries is the number of entries get-entries returns at most.
	maxGetEntries int64
	// corrupt is the fingerprint of an issuer served with other bytes.
	corrupt string
	// forbidden makes the static log answer 403, not 404, for what it does
	// not have.
	forbidden bool
	// limit, if set, is the rate of the requests for entries the log
	// answers. It answers 429 to the others, and counts them in refused.
	limit   *rate.Limiter
	refused atomic.Int64

	mu       sync.Mutex
	requests map[string]int
}

func (l *fakeLog) count(path string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.requests[path]
}

// countPrefix returns the number of requests for paths that start with prefix.
func (l *fakeLog) countPrefix(prefix string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for p, c := range l.requests {
		if strings.HasPrefix(p, prefix) {
			n += c
		}
	}
	return n
}

func (l *fakeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	if l.requests == nil {
		l.requests = map[string]int{}
	}
	l.requests[r.URL.Path]++
	l.mu.Unlock()

	if p := r.URL.Path; l.limit != nil && (strings.HasPrefix(p, "/static/tile/") || p == "/rfc/ct/v1/get-entries") && !l.limit.Allow() {
		l.refused.Add(1)
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	size := l.served.Load()
	switch path := r.URL.Path; {
	case path == "/static/checkpoint":
		fmt.Fprintf(w, "fake.example/log\n%d\nhash\n\n— signature\n", size)
	case strings.HasPrefix(path, "/static/tile/data/"):
		name, width, partial := strings.Cut(strings.TrimPrefix(path, "/static/"), ".p/")
		n, ok := dataTileIndex(name)
		first := n * entriesPerTile
		// A tile is served in full, or with the entries the log has of it.
		want := int64(entriesPerTile)
		if partial {
			want, _ = strconv.ParseInt(width, 10, 64)
		}
		if !ok || first >= size || min(size-first, entriesPerTile) != want {
			if l.forbidden {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(buildTile(l.entries[first : first+want]))
	case strings.HasPrefix(path, "/static/issuer/"):
		fp := strings.TrimPrefix(path, "/static/issuer/")
		for _, e := range l.entries {
			for _, c := range e.chain {
				if fpOf(c) != fp {
					continue
				}
				if fp == l.corrupt {
					c = []byte("not the certificate")
				}
				_, _ = w.Write(c)
				return
			}
		}
		http.NotFound(w, r)
	case path == "/submit/ct/v1/get-roots", path == "/rfc/ct/v1/get-roots":
		resp := getRootsResponse{}
		for _, r := range l.roots {
			resp.Certificates = append(resp.Certificates, base64.StdEncoding.EncodeToString(r))
		}
		_ = json.NewEncoder(w).Encode(resp)
	case path == "/rfc/ct/v1/get-sth":
		// An empty root hash, and an empty ECDSA signature.
		fmt.Fprintf(w, `{"tree_size": %d, "timestamp": 1, "sha256_root_hash": %q, "tree_head_signature": "BAMAAA=="}`, size, base64.StdEncoding.EncodeToString(make([]byte, sha256.Size)))
	case path == "/rfc/ct/v1/get-entries":
		start, err1 := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
		end, err2 := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
		if err1 != nil || err2 != nil || start < 0 || end < start || end >= size {
			http.Error(w, "bad range", http.StatusBadRequest)
			return
		}
		end = min(end, start+l.maxGetEntries-1)
		type leafEntry struct {
			LeafInput []byte `json:"leaf_input"`
			ExtraData []byte `json:"extra_data"`
		}
		var resp struct {
			Entries []leafEntry `json:"entries"`
		}
		for _, e := range l.entries[start : end+1] {
			leafInput, extraData := buildLeaf(e)
			resp.Entries = append(resp.Entries, leafEntry{LeafInput: leafInput, ExtraData: extraData})
		}
		_ = json.NewEncoder(w).Encode(resp)
	default:
		http.NotFound(w, r)
	}
}

// buildLeaf returns an entry as get-entries does: a MerkleTreeLeaf, and the
// chain.
func buildLeaf(e testEntry) (leafInput, extraData []byte) {
	if e.timestamp == 0 {
		e.timestamp = testTimestamp
	}
	certs := func(b *cryptobyte.Builder) {
		for _, c := range e.chain {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c) })
		}
	}
	leaf, extra := &cryptobyte.Builder{}, &cryptobyte.Builder{}
	leaf.AddUint8(0) // version
	leaf.AddUint8(0) // leaf_type
	leaf.AddUint64(e.timestamp)
	if e.precert {
		leaf.AddUint16(1)
		leaf.AddBytes(make([]byte, sha256.Size)) // issuer_key_hash
		leaf.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("tbs")) })
		extra.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.leaf) })
	} else {
		leaf.AddUint16(0)
		leaf.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.leaf) })
	}
	leaf.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {}) // extensions
	extra.AddUint24LengthPrefixed(certs)
	return leaf.BytesOrPanic(), extra.BytesOrPanic()
}

// newFakeLog serves entries, and returns a log list with the two logs:
// test_static and test_rfc6962.
func newFakeLog(t *testing.T, entries []testEntry, roots ...[]byte) (l *fakeLog, staticURL, rfcURL, logList string) {
	t.Helper()
	l = &fakeLog{entries: entries, roots: roots, maxGetEntries: 100}
	l.served.Store(int64(len(entries)))
	srv := httptest.NewServer(l)
	t.Cleanup(srv.Close)
	staticURL, rfcURL = srv.URL+"/static/", srv.URL+"/rfc/"
	logList = filepath.Join(t.TempDir(), "log_list.json")
	list := fmt.Sprintf(`{"operators": [{"name": "Test",
	  "logs": [{"name": "test_rfc6962", "description": "Test RFC 6962 log", "url": %q, "state": {"usable": {}}}],
	  "tiled_logs": [{"name": "test_static", "description": "Test static log", "submission_url": %q, "monitoring_url": %q, "state": {"qualified": {}}}]}]}`,
		rfcURL, srv.URL+"/submit/", staticURL)
	if err := os.WriteFile(logList, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	return l, staticURL, rfcURL, logList
}

// liveConfig returns the settings of a run on a fake log, with one worker so
// that tiles are read in order.
func liveConfig(t *testing.T, logURL, logList string, tesseractRoots ...[]byte) *config {
	t.Helper()
	roots := filepath.Join(t.TempDir(), "tesseract.json")
	if err := os.WriteFile(roots, getRootsJSON(t, tesseractRoots...), 0o644); err != nil {
		t.Fatal(err)
	}
	return &config{
		log:            logURL,
		logList:        logList,
		since:          time.Hour,
		fetchers:       2,
		zips:           "all",
		out:            t.TempDir(),
		workers:        1,
		tesseractRoots: roots,
		ctgo:           true,
		serverAuth:     true,
		detail:         detailAll,
	}
}

// results is what a run wrote, without what depends on where the entries
// came from.
type results struct {
	Entries, Diagnosed, AllOK int64
	Buckets                   string
	Records                   []record
}

func readResults(t *testing.T, out string) results {
	t.Helper()
	s, err := readSummary(filepath.Join(out, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	buckets, err := json.Marshal(s.Buckets)
	if err != nil {
		t.Fatal(err)
	}
	records := readRecords(t, filepath.Join(out, "000.jsonl.gz"))
	sort.Slice(records, func(i, j int) bool { return records[i].Index < records[j].Index })
	return results{Entries: s.Entries, Diagnosed: s.Diagnosed, AllOK: s.AllOK, Buckets: string(buckets), Records: records}
}

// TestLiveLogsMatchArchive checks that the entries of a log give the same
// results whether they are read from its archive, from its tiles or with
// get-entries.
func TestLiveLogsMatchArchive(t *testing.T) {
	trusted := newRoot(t, "Trusted Root")
	untrusted := newRoot(t, "Untrusted Root")
	unknown := newRoot(t, "Unknown Root")
	ca := newCA(t, trusted, "Issuing CA")
	untrustedCA := newCA(t, untrusted, "Cross-signed CA")
	// The same CA, signed by the trusted root.
	cross := issue(t, trusted, untrustedCA.key, caTemplate("Cross-signed CA"))
	unknownCA := newCA(t, unknown, "Unknown CA")

	good := testEntry{leaf: newLeaf(t, ca), chain: ders(ca, trusted)}
	const total = 2*entriesPerTile + 88
	entries := make([]testEntry, total)
	for i := range entries {
		entries[i] = good
	}
	entries[1] = testEntry{
		leaf: newLeaf(t, ca, func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, ctPoison)
		}),
		precert: true,
		chain:   ders(ca, trusted),
	}
	// TesseraCT does not trust the root of these two, but would accept
	// them with the cross-signed certificate. A live log only shows it
	// with a later entry, of the last tile.
	entries[2] = testEntry{leaf: newLeaf(t, untrustedCA), chain: ders(untrustedCA, untrusted)}
	entries[300] = testEntry{leaf: newLeaf(t, untrustedCA), chain: ders(untrustedCA, untrusted)}
	entries[550] = testEntry{leaf: newLeaf(t, untrustedCA), chain: ders(cross, trusted)}
	// No other chain for this one.
	entries[3] = testEntry{leaf: newLeaf(t, unknownCA), chain: ders(unknownCA, unknown)}

	archive := t.TempDir()
	writeArchiveZip(t, archive, "000.zip", []*testCert{trusted, untrusted, unknown, ca, untrustedCA, cross, unknownCA}, map[string][]byte{
		"tile/data/000":      buildTile(entries[:256]),
		"tile/data/001":      buildTile(entries[256:512]),
		"tile/data/002.p/88": buildTile(entries[512:]),
	})
	log, staticURL, rfcURL, logList := newFakeLog(t, entries, trusted.der, untrusted.der, unknown.der)

	fromArchive := liveConfig(t, "", "", trusted.der)
	fromArchive.archive, fromArchive.ogLogRoots = archive, rfcURL+"ct/v1/get-roots"
	if err := run(context.Background(), fromArchive); err != nil {
		t.Fatalf("run() on the archive err = %v", err)
	}
	want := readResults(t, fromArchive.out)

	// What the test is about: entries that need the second diagnosis.
	if want.Entries != total || want.AllOK != total-3 {
		t.Errorf("archive: %d entries, %d accepted everywhere, want %d, %d", want.Entries, want.AllOK, total, total-3)
	}
	wantOutcomes := map[int64]string{
		2:   "fail_root_not_trusted:fail_without_root+ok_with_other_chain",
		3:   "fail_root_not_trusted:fail_without_root+fail_with_other_chain",
		300: "fail_root_not_trusted:fail_without_root+ok_with_other_chain",
	}
	gotOutcomes := map[int64]string{}
	for _, r := range want.Records {
		gotOutcomes[r.Index] = r.outcome("unlax509/tesseract_roots")
	}
	if !reflect.DeepEqual(gotOutcomes, wantOutcomes) {
		t.Errorf("archive: outcomes of unlax509/tesseract_roots = %v, want %v", gotOutcomes, wantOutcomes)
	}

	for _, tc := range []struct {
		name string
		url  string
		// workers is 1 to read the tiles in order, and more to read them
		// in any order.
		workers int
		// wantGetRoots is where the roots of the log come from.
		wantGetRoots string
	}{
		{name: "static log", url: staticURL, workers: 1, wantGetRoots: "/submit/ct/v1/get-roots"},
		{name: "static log, in any order", url: staticURL, workers: 4, wantGetRoots: "/submit/ct/v1/get-roots"},
		{name: "RFC 6962 log", url: rfcURL, workers: 1, wantGetRoots: "/rfc/ct/v1/get-roots"},
		{name: "RFC 6962 log, in any order", url: rfcURL, workers: 4, wantGetRoots: "/rfc/ct/v1/get-roots"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := log.count(tc.wantGetRoots)
			cfg := liveConfig(t, tc.url, logList, trusted.der)
			cfg.workers = tc.workers

			if err := run(context.Background(), cfg); err != nil {
				t.Fatalf("run() err = %v", err)
			}

			if got := readResults(t, cfg.out); !reflect.DeepEqual(got, want) {
				t.Errorf("results = %+v, want the ones of the archive: %+v", got, want)
			}
			if got := log.count(tc.wantGetRoots) - before; got != 1 {
				t.Errorf("%d requests for %s, want 1", got, tc.wantGetRoots)
			}
			settings, err := os.ReadFile(filepath.Join(cfg.out, "run.json"))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]string
			if err := json.Unmarshal(settings, &got); err != nil {
				t.Fatal(err)
			}
			_, hasArchive := got["archive"]
			if hasArchive || got["log"] != tc.url || got["from-index"] != "0" || got["to-index"] != strconv.Itoa(total) {
				t.Errorf("run.json = %v, want the log and the entries 0 to %d, and no archive", got, total)
			}
		})
	}

	// get-entries returned 100 entries at a time: 3 requests for a full
	// tile, 1 for the last one.
	if got, want := log.count("/rfc/ct/v1/get-entries"), 2*(3+3+1+3); got < want {
		t.Errorf("%d get-entries requests, want at least %d", got, want)
	}
}

func TestLiveRunFetchesIssuersOnce(t *testing.T) {
	root := newRoot(t, "Root")
	ca := newCA(t, root, "Issuing CA")
	entries := make([]testEntry, 8*entriesPerTile)
	for i := range entries {
		entries[i] = testEntry{leaf: newLeaf(t, ca), chain: ders(ca, root)}
	}
	log, staticURL, _, logList := newFakeLog(t, entries, root.der)
	cfg := liveConfig(t, staticURL, logList, root.der)
	// Every tile starts with the same issuers to fetch.
	cfg.workers, cfg.fetchers = 8, 8

	if err := run(context.Background(), cfg); err != nil {
		t.Fatalf("run() err = %v", err)
	}

	for _, c := range []*testCert{root, ca} {
		if got := log.count("/static/issuer/" + fpOf(c.der)); got != 1 {
			t.Errorf("%d requests for the issuer %s, want 1", got, c.x.Subject)
		}
	}
	if got := readResults(t, cfg.out); got.Entries != int64(len(entries)) || got.AllOK != got.Entries {
		t.Errorf("%d entries, %d accepted everywhere, want %d, %d", got.Entries, got.AllOK, len(entries), len(entries))
	}
}

func TestLiveRunRejectsWrongIssuer(t *testing.T) {
	root := newRoot(t, "Root")
	ca := newCA(t, root, "Issuing CA")
	log, staticURL, _, logList := newFakeLog(t, []testEntry{{leaf: newLeaf(t, ca), chain: ders(ca, root)}}, root.der)
	log.corrupt = fpOf(ca.der)
	cfg := liveConfig(t, staticURL, logList, root.der)

	err := run(context.Background(), cfg)

	if err == nil || !strings.Contains(err.Error(), "does not hash to its name") {
		t.Errorf("run() err = %v, want it to refuse the issuer", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.out, "000.summary.json")); err == nil {
		t.Error("the chunk has a summary, want none")
	}
}

// TestStaticLogReadsPartialTile checks that the last tile of a window is read
// whatever the log has become since the size of the log was read.
func TestStaticLogReadsPartialTile(t *testing.T) {
	entries := make([]testEntry, 2*entriesPerTile)
	for i := range entries {
		entries[i] = testEntry{leaf: []byte(strconv.Itoa(i))}
	}
	// The window ends 44 entries into the second tile.
	const end = entriesPerTile + 44
	for _, tc := range []struct {
		name string
		// served is the size of the log when the tile is read.
		served int64
		// forbidden is set if the log answers 403 for what it does not have.
		forbidden bool
	}{
		{name: "the log has not grown", served: end},
		{name: "the tile is larger, and still partial", served: end + 10},
		{name: "the tile is full", served: 2 * entriesPerTile},
		{name: "the log has not grown, 403", served: end, forbidden: true},
		{name: "the tile is larger, and still partial, 403", served: end + 10, forbidden: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, staticURL, _, _ := newFakeLog(t, entries)
			log.served.Store(tc.served)
			log.forbidden = tc.forbidden
			l, err := newLiveLog(&listedLog{Kind: kindStatic, URL: staticURL}, newThrottle(1, 0))
			if err != nil {
				t.Fatal(err)
			}

			got, _, err := l.tile(context.Background(), 1, end)
			if err != nil {
				t.Fatalf("tile() err = %v", err)
			}

			if len(got) != 44 || got[0].index != entriesPerTile || string(got[43].leaf) != strconv.Itoa(end-1) {
				t.Errorf("tile() = %d entries, want the 44 entries from %d", len(got), entriesPerTile)
			}
			// The size of the log tells which file the log serves: when
			// the log has not grown, nothing else is asked for.
			if tc.served == end {
				if partial, all := log.count("/static/tile/data/001.p/44"), log.countPrefix("/static/"); partial != 1 || all != 1 {
					t.Errorf("%d requests, %d of them for the partial tile of 44 entries, want 1 and 1", all, partial)
				}
			}
		})
	}
}

// TestLiveRunSlowsDownForLog checks that a run gets through a log that only
// answers a few requests per second, without sending it many more.
func TestLiveRunSlowsDownForLog(t *testing.T) {
	quickThrottle(t, 20*time.Millisecond)
	root := newRoot(t, "Root")
	entry := testEntry{leaf: newLeaf(t, root), chain: ders(root)}
	entries := make([]testEntry, 24*entriesPerTile)
	for i := range entries {
		entries[i] = entry
	}
	for _, kind := range []string{kindStatic, kindRFC6962} {
		t.Run(kind, func(t *testing.T) {
			log, staticURL, rfcURL, logList := newFakeLog(t, entries, root.der)
			logURL, requests := staticURL, "/static/tile/"
			if kind == kindRFC6962 {
				logURL, requests = rfcURL, "/rfc/ct/v1/get-entries"
			}
			// The log answers 20 requests for entries per second: a third
			// of what the run asks for at first, 60 tiles per second.
			log.maxGetEntries = entriesPerTile
			log.limit = rate.NewLimiter(20, 2)
			cfg := liveConfig(t, logURL, logList, root.der)
			cfg.workers, cfg.fetchers, cfg.maxRate = 8, 8, 60*entriesPerTile

			if err := run(context.Background(), cfg); err != nil {
				t.Fatalf("run() err = %v", err)
			}

			if got := readResults(t, cfg.out); got.Entries != int64(len(entries)) || got.AllOK != got.Entries {
				t.Errorf("%d entries, %d accepted everywhere, want %d, %d", got.Entries, got.AllOK, len(entries), len(entries))
			}
			sent, refused := log.countPrefix(requests), int(log.refused.Load())
			if refused == 0 {
				t.Error("the log refused no request: the test does not test what it means to")
			}
			// A client that does not slow down has most of its requests
			// refused.
			if refused > sent/3 {
				t.Errorf("the log refused %d requests of %d, want a third at most", refused, sent)
			}
			t.Logf("%s: the log refused %d requests of %d", kind, refused, sent)
		})
	}
}

// TestLiveRunKeepsWindow checks that the entries to read are chosen once,
// while the log grows.
func TestLiveRunKeepsWindow(t *testing.T) {
	root := newRoot(t, "Root")
	entry := testEntry{leaf: newLeaf(t, root), chain: ders(root)}
	entries := make([]testEntry, 2*entriesPerTile+10)
	for i := range entries {
		entries[i] = entry
		// An entry per second: the last hour is the whole log.
		entries[i].timestamp = testTimestamp + uint64(i)*1000
	}
	for _, kind := range []string{kindStatic, kindRFC6962} {
		t.Run(kind, func(t *testing.T) {
			log, staticURL, rfcURL, logList := newFakeLog(t, entries, root.der)
			logURL, tiles := staticURL, "/static/tile/"
			if kind == kindRFC6962 {
				logURL, tiles = rfcURL, "/rfc/ct/v1/get-entries"
			}
			const size = entriesPerTile + 44
			log.served.Store(size)
			cfg := liveConfig(t, logURL, logList, root.der)
			cfg.since = 10 * time.Minute

			// What -print-chunks does: choose the entries, and stop.
			chosen := *cfg
			chosen.printChunks = true
			if err := run(context.Background(), &chosen); err != nil {
				t.Fatalf("run() with -print-chunks err = %v", err)
			}
			windowPath := filepath.Join(cfg.out, "window.json")
			window, err := os.ReadFile(windowPath)
			if err != nil {
				t.Fatal(err)
			}
			var w struct {
				Log struct {
					Name string `json:"name"`
					Kind string `json:"kind"`
				} `json:"log"`
				Since     string `json:"since"`
				TreeSize  int64  `json:"tree_size"`
				FromIndex int64  `json:"from_index"`
				ToIndex   int64  `json:"to_index"`
			}
			if err := json.Unmarshal(window, &w); err != nil {
				t.Fatal(err)
			}
			if w.Log.Name != "test_"+kind || w.Log.Kind != kind || w.Since != "10m0s" || w.TreeSize != size || w.FromIndex != 0 || w.ToIndex != size {
				t.Errorf("window.json = %+v, want the entries 0 to %d of test_%s", w, size, kind)
			}
			if _, err := os.Stat(filepath.Join(cfg.out, "000.summary.json")); err == nil {
				t.Error("-print-chunks processed a chunk")
			}

			// The log grows: the last tile of the window is now full, and
			// the last 10 minutes start later.
			log.served.Store(int64(len(entries)))
			if err := run(context.Background(), cfg); err != nil {
				t.Fatalf("run() err = %v", err)
			}
			if got := readResults(t, cfg.out); got.Entries != size || got.AllOK != size {
				t.Errorf("%d entries, %d accepted everywhere, want %d, %d", got.Entries, got.AllOK, size, size)
			}
			if got, err := os.ReadFile(windowPath); err != nil || string(got) != string(window) {
				t.Errorf("window.json changed: %s, %v, want %s", got, err, window)
			}

			// Running again reads nothing: the chunk is done.
			before := log.countPrefix(tiles)
			if err := run(context.Background(), cfg); err != nil {
				t.Fatalf("second run() err = %v", err)
			}
			if got := log.countPrefix(tiles) - before; got != 0 {
				t.Errorf("the second run made %d requests for entries, want 0", got)
			}

			// The output directory is tied to the window.
			other := *cfg
			other.since = time.Hour
			if err := run(context.Background(), &other); err == nil || !strings.Contains(err.Error(), "window.json") {
				t.Errorf("run() with another -since err = %v, want it to refuse the output directory", err)
			}
		})
	}
}

func TestLiveRunFlags(t *testing.T) {
	root := newRoot(t, "Root")
	_, staticURL, _, logList := newFakeLog(t, []testEntry{{leaf: newLeaf(t, root), chain: ders(root)}}, root.der)
	for _, tc := range []struct {
		name   string
		change func(*config)
		want   string
	}{
		{name: "archive too", change: func(c *config) { c.archive = t.TempDir() }, want: "cannot be used together"},
		{name: "not in the log list", change: func(c *config) { c.log = staticURL + "other/" }, want: "no log is read from"},
		{name: "not a URL", change: func(c *config) { c.log = "test_static" }, want: "not an HTTP(S) URL"},
		{name: "no fetcher", change: func(c *config) { c.fetchers = 0 }, want: "-fetchers"},
		{name: "negative rate", change: func(c *config) { c.maxRate = -1 }, want: "-max-entries-per-second"},
		{name: "no duration", change: func(c *config) { c.since = 0 }, want: "-since"},
		{name: "chunk out of the window", change: func(c *config) { c.zips = "1" }, want: "001.zip is not part of"},
		{name: "print-chunks of an archive", change: func(c *config) { c.log, c.printChunks = "", true }, want: "-print-chunks needs -log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := liveConfig(t, staticURL, logList, root.der)
			tc.change(cfg)

			if err := run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("run() err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
