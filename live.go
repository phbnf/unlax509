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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/torchwood"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
	"golang.org/x/mod/sumdb/tlog"
)

// This file reads a log that is still served, instead of its archive: the
// entries of its last days, from its tiles or from get-entries. throttle.go
// keeps the load on the log down.

// Kinds of logs.
const (
	// kindStatic is a c2sp.org/static-ct-api log, read from its tiles.
	kindStatic = "static"
	// kindRFC6962 is an RFC 6962 log, read with get-entries.
	kindRFC6962 = "rfc6962"
)

// stateUsable is the state of the logs that -list-logs lists.
const stateUsable = "usable"

// tilesPerChunk is the number of data tiles of a zip of a ct-archive. A live
// log is processed in chunks that hold the entries its zips would.
const tilesPerChunk = 65536

// temporalInterval is the range of NotAfter a log accepts.
type temporalInterval struct {
	StartInclusive time.Time `json:"start_inclusive"`
	EndExclusive   time.Time `json:"end_exclusive"`
}

// listedLog is a log of a log list.
type listedLog struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Kind is kindStatic or kindRFC6962.
	Kind string `json:"kind"`
	// URL is where the entries are read from: the url of an RFC 6962 log,
	// the monitoring_url of a static one. It ends with a slash.
	URL string `json:"url"`
	// SubmissionURL is the submission_url of a static log, which serves
	// get-roots. It is empty for an RFC 6962 log.
	SubmissionURL    string            `json:"submission_url,omitempty"`
	State            string            `json:"state"`
	TemporalInterval *temporalInterval `json:"temporal_interval,omitempty"`
}

// getRootsURL returns the URL of the get-roots endpoint of the log.
func (l *listedLog) getRootsURL() string {
	if l.SubmissionURL != "" {
		return l.SubmissionURL + "ct/v1/get-roots"
	}
	return l.URL + "ct/v1/get-roots"
}

// logListEntry is a log as a log list describes it, for both kinds of logs.
type logListEntry struct {
	Name             string                     `json:"name"`
	Description      string                     `json:"description"`
	URL              string                     `json:"url"`
	SubmissionURL    string                     `json:"submission_url"`
	MonitoringURL    string                     `json:"monitoring_url"`
	State            map[string]json.RawMessage `json:"state"`
	TemporalInterval *temporalInterval          `json:"temporal_interval"`
}

func withSlash(u string) string {
	if u == "" || strings.HasSuffix(u, "/") {
		return u
	}
	return u + "/"
}

// nameFromURL makes a name for a log that the list does not name.
func nameFromURL(u string) string {
	u = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"), "/")
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, strings.ToLower(u))
}

// parseLogList returns the logs of a log list in the format of
// https://www.gstatic.com/ct/log_list/v3/log_list.json, in the order of the
// list.
func parseLogList(data []byte) ([]listedLog, error) {
	var list struct {
		Operators []struct {
			Logs      []logListEntry `json:"logs"`
			TiledLogs []logListEntry `json:"tiled_logs"`
		} `json:"operators"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	var out []listedLog
	add := func(e *logListEntry, kind string) {
		l := listedLog{
			Name:             e.Name,
			Description:      e.Description,
			Kind:             kind,
			URL:              withSlash(e.URL),
			TemporalInterval: e.TemporalInterval,
		}
		if kind == kindStatic {
			l.URL, l.SubmissionURL = withSlash(e.MonitoringURL), withSlash(e.SubmissionURL)
		}
		if l.Name == "" {
			l.Name = nameFromURL(l.URL)
		}
		// A log has one state.
		for s := range e.State {
			l.State = s
		}
		out = append(out, l)
	}
	for _, op := range list.Operators {
		for i := range op.Logs {
			add(&op.Logs[i], kindRFC6962)
		}
		for i := range op.TiledLogs {
			add(&op.TiledLogs[i], kindStatic)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no log")
	}
	return out, nil
}

// readLogList reads a log list from src, an HTTP(S) URL or a file.
func readLogList(ctx context.Context, src string) ([]listedLog, error) {
	var data []byte
	var err error
	if isURL(src) {
		data, err = httpGet(ctx, http.DefaultClient, src, "")
	} else {
		data, err = os.ReadFile(src)
	}
	if err == nil {
		var logs []listedLog
		if logs, err = parseLogList(data); err == nil {
			return logs, nil
		}
	}
	return nil, fmt.Errorf("log list %s: %w", src, err)
}

// usableLogs returns the logs that are in the usable state.
func usableLogs(logs []listedLog) []listedLog {
	var out []listedLog
	for _, l := range logs {
		if l.State == stateUsable {
			out = append(out, l)
		}
	}
	return out
}

// findLog returns the log that is read from u, whatever its state.
func findLog(logs []listedLog, u string) (*listedLog, error) {
	for i := range logs {
		if logs[i].URL == withSlash(u) {
			return &logs[i], nil
		}
	}
	return nil, fmt.Errorf("no log is read from %s in the log list: -log takes the url of an RFC 6962 log, or the monitoring_url of a static one", u)
}

// listLogs prints the name, the URL and the kind of the usable logs of the
// log list.
func listLogs(ctx context.Context, src string, w io.Writer) error {
	logs, err := readLogList(ctx, src)
	if err != nil {
		return err
	}
	for _, l := range usableLogs(logs) {
		if _, err := fmt.Fprintf(w, "%s %s %s\n", l.Name, l.URL, l.Kind); err != nil {
			return err
		}
	}
	return nil
}

// liveLog reads a log that is still served.
type liveLog interface {
	// size returns the number of entries of the log.
	size(ctx context.Context) (int64, error)
	// tile returns the entries of data tile n: the ones from n*256 up to
	// the next multiple of 256, or up to end if it comes first. It also
	// returns the certificates of their chains that the log sent along,
	// by fingerprint.
	tile(ctx context.Context, n, end int64) ([]entry, map[[sha256.Size]byte][]byte, error)
	// issuer returns the certificate of a chain that tile did not return.
	issuer(ctx context.Context, fp [sha256.Size]byte) ([]byte, error)
	// timestamp returns the timestamp of entry i of a log of size entries,
	// reading as little as the log allows.
	timestamp(ctx context.Context, i, size int64) (uint64, error)
}

// newLiveLog returns what reads the log l. Its requests go through t, see
// throttle: the libraries that send them have their own, simpler, ways to
// try again, which only come into play once the throttle has given up.
func newLiveLog(l *listedLog, t *throttle) (liveLog, error) {
	switch l.Kind {
	case kindStatic:
		f, err := torchwood.NewTileFetcher(l.URL,
			torchwood.WithTilePath(staticTilePath),
			torchwood.WithHTTPClient(t.client()),
			torchwood.WithUserAgent(userAgent))
		if err != nil {
			return nil, err
		}
		return &staticLog{url: l.URL, f: f, t: t}, nil
	case kindRFC6962:
		c, err := client.New(l.URL, t.client(), jsonclient.Options{UserAgent: userAgent})
		if err != nil {
			return nil, err
		}
		return &rfc6962Log{url: l.URL, c: c, t: t}, nil
	}
	return nil, fmt.Errorf("%s: unknown kind of log %q", l.URL, l.Kind)
}

// staticLog is a c2sp.org/static-ct-api log, read with the tile fetcher of
// filippo.io/torchwood.
type staticLog struct {
	url string
	f   *torchwood.TileFetcher
	t   *throttle
}

// staticTilePath returns the path of a data tile of a static log: of the
// full tile, or of the partial tile of t.W entries.
func staticTilePath(t tlog.Tile) string {
	if t.L != -1 {
		panic(fmt.Sprintf("not a data tile: %+v", t))
	}
	if t.W < entriesPerTile {
		return fmt.Sprintf("%s.p/%d", dataTilePath(t.N), t.W)
	}
	return dataTilePath(t.N)
}

func (l *staticLog) size(ctx context.Context) (int64, error) {
	b, err := l.f.ReadEndpoint(ctx, "checkpoint")
	if err != nil {
		return 0, err
	}
	// The origin, then the size.
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 {
		return 0, fmt.Errorf("%scheckpoint: %d lines", l.url, len(lines))
	}
	n, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%scheckpoint: unexpected size %q", l.url, lines[1])
	}
	return n, nil
}

// read returns data tile n, as the log serves it when the tile has width
// entries.
func (l *staticLog) read(ctx context.Context, n int64, width int) ([]byte, error) {
	data, err := l.f.ReadTiles(ctx, []tlog.Tile{{H: torchwood.TileHeight, L: -1, N: n, W: width}})
	if err != nil {
		return nil, err
	}
	return data[0], nil
}

func (l *staticLog) tile(ctx context.Context, n, end int64) ([]entry, map[[sha256.Size]byte][]byte, error) {
	first := n * entriesPerTile
	// A log of end entries serves exactly one file for this tile: the full
	// tile, or the partial tile of the entries it has.
	want := int(min(entriesPerTile, end-first))
	data, err := l.read(ctx, n, want)
	if err != nil && want < entriesPerTile {
		// A log may delete a partial tile once it has grown. See which
		// file it serves for this tile now.
		size, serr := l.size(ctx)
		if serr != nil {
			return nil, nil, err
		}
		if now := int(min(entriesPerTile, size-first)); now > want {
			data, err = l.read(ctx, n, now)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	entries, err := parseTile(data, first)
	if err != nil {
		return nil, nil, fmt.Errorf("%s%s: %w", l.url, dataTilePath(n), err)
	}
	if len(entries) < want {
		return nil, nil, fmt.Errorf("%s%s: %d entries, want %d", l.url, dataTilePath(n), len(entries), want)
	}
	// The tile is larger if the log has grown since its size was read.
	entries = entries[:want]
	return entries, nil, l.t.pay(ctx, len(entries))
}

func (l *staticLog) issuer(ctx context.Context, fp [sha256.Size]byte) ([]byte, error) {
	path := fmt.Sprintf("issuer/%x", fp)
	der, err := l.f.ReadEndpoint(ctx, path)
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(der) != fp {
		return nil, fmt.Errorf("%s%s does not hash to its name", l.url, path)
	}
	return der, nil
}

// timestamp reads the tile of the entry: a static log serves nothing smaller.
func (l *staticLog) timestamp(ctx context.Context, i, size int64) (uint64, error) {
	entries, _, err := l.tile(ctx, i/entriesPerTile, size)
	if err != nil {
		return 0, err
	}
	return entries[i%entriesPerTile].timestamp, nil
}

// rfc6962Log is an RFC 6962 log, read with the client of
// certificate-transparency-go.
type rfc6962Log struct {
	url string
	c   *client.LogClient
	t   *throttle
}

func (l *rfc6962Log) size(ctx context.Context) (int64, error) {
	sth, err := l.c.GetSTH(ctx)
	if err != nil {
		return 0, fmt.Errorf("%sct/v1/get-sth: %w", l.url, err)
	}
	return int64(sth.TreeSize), nil
}

func (l *rfc6962Log) tile(ctx context.Context, n, end int64) ([]entry, map[[sha256.Size]byte][]byte, error) {
	next := n * entriesPerTile
	last := min(next+entriesPerTile, end) - 1
	entries := make([]entry, 0, last-next+1)
	certs := map[[sha256.Size]byte][]byte{}
	// A log returns as many entries as it wants to: ask for what is left
	// until it has sent them all. A tile starts at a multiple of 256, so
	// that requests start where logs that align their answers end them.
	for next <= last {
		resp, err := l.c.GetRawEntries(ctx, next, last)
		if err != nil {
			return nil, nil, fmt.Errorf("%sct/v1/get-entries?start=%d&end=%d: %w", l.url, next, last, err)
		}
		if got := int64(len(resp.Entries)); got == 0 || got > last-next+1 {
			return nil, nil, fmt.Errorf("%sct/v1/get-entries?start=%d&end=%d: %d entries", l.url, next, last, got)
		}
		for i := range resp.Entries {
			raw, err := ct.RawLogEntryFromLeaf(next, &resp.Entries[i])
			if err != nil {
				return nil, nil, fmt.Errorf("%s: entry %d: %w", l.url, next, err)
			}
			e := entry{
				index:     next,
				timestamp: raw.Leaf.TimestampedEntry.Timestamp,
				precert:   raw.Leaf.TimestampedEntry.EntryType == ct.PrecertLogEntryType,
				// The certificate, or the precertificate as it was submitted.
				leaf: raw.Cert.Data,
			}
			for _, c := range raw.Chain {
				fp := sha256.Sum256(c.Data)
				e.chain = append(e.chain, fp)
				certs[fp] = c.Data
			}
			entries = append(entries, e)
			next++
		}
		if err := l.t.pay(ctx, len(resp.Entries)); err != nil {
			return nil, nil, err
		}
	}
	return entries, certs, nil
}

// timestamp asks for the entry alone.
func (l *rfc6962Log) timestamp(ctx context.Context, i, _ int64) (uint64, error) {
	resp, err := l.c.GetRawEntries(ctx, i, i)
	if err != nil {
		return 0, fmt.Errorf("%sct/v1/get-entries?start=%d&end=%d: %w", l.url, i, i, err)
	}
	if len(resp.Entries) != 1 {
		return 0, fmt.Errorf("%sct/v1/get-entries?start=%d&end=%d: %d entries", l.url, i, i, len(resp.Entries))
	}
	raw, err := ct.RawLogEntryFromLeaf(i, &resp.Entries[0])
	if err != nil {
		return 0, fmt.Errorf("%s: entry %d: %w", l.url, i, err)
	}
	return raw.Leaf.TimestampedEntry.Timestamp, l.t.pay(ctx, 1)
}

func (l *rfc6962Log) issuer(_ context.Context, fp [sha256.Size]byte) ([]byte, error) {
	return nil, fmt.Errorf("%s: no certificate %x: get-entries sends the chain of every entry", l.url, fp)
}

// window is the part of a live log that a run covers. It is resolved once,
// and stored in the output directory: a run that is resumed, or split between
// processes, covers the same entries.
type window struct {
	Log listedLog `json:"log"`
	// Since is the -since the window was resolved with.
	Since string `json:"since"`
	// ResolvedAt is when the size of the log was read.
	ResolvedAt time.Time `json:"resolved_at"`
	// TreeSize is the size of the log then.
	TreeSize int64 `json:"tree_size"`
	// NewestEntry is the timestamp of its last entry.
	NewestEntry time.Time `json:"newest_entry"`
	// FromIndex and ToIndex are the entries covered: FromIndex and up, below
	// ToIndex. FromIndex is a multiple of 256, and ToIndex is TreeSize.
	FromIndex int64 `json:"from_index"`
	ToIndex   int64 `json:"to_index"`
	// FromEntry is the timestamp of the entry at FromIndex.
	FromEntry time.Time `json:"from_entry"`
}

// findWindow looks for the entries of l that are at most since older than
// its last one.
//
// Timestamps are the ones the log gave its entries. They mostly grow with the
// index, but not strictly: the window starts with the data tile that comes
// before the first one that starts in the window. That tile is read whole.
func findWindow(ctx context.Context, l liveLog, since time.Duration) (*window, error) {
	w := &window{Since: since.String(), ResolvedAt: time.Now().UTC().Truncate(time.Second)}
	size, err := l.size(ctx)
	if err != nil {
		return nil, err
	}
	w.TreeSize, w.ToIndex = size, size
	if size == 0 {
		return w, nil
	}
	tiles := (size + entriesPerTile - 1) / entriesPerTile
	at := func(i int64) (time.Time, error) {
		ts, err := l.timestamp(ctx, i, size)
		if err != nil {
			return time.Time{}, err
		}
		return time.UnixMilli(int64(ts)).UTC(), nil
	}
	// first returns the timestamp of the first entry of a tile.
	first := func(n int64) (time.Time, error) { return at(n * entriesPerTile) }
	if w.NewestEntry, err = at(size - 1); err != nil {
		return nil, err
	}
	cut := w.NewestEntry.Add(-since)

	// The first tile that starts in the window, or tiles if none does.
	lo, hi := int64(0), tiles
	for lo < hi {
		mid := lo + (hi-lo)/2
		t, err := first(mid)
		if err != nil {
			return nil, err
		}
		if t.Before(cut) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	from := max(lo-1, 0)
	w.FromIndex = from * entriesPerTile
	if w.FromEntry, err = first(from); err != nil {
		return nil, err
	}
	return w, nil
}

// chunks returns the numbers of the chunks the window has entries in. Chunk n
// holds the entries that zip n of an archive of the log would.
func (w *window) chunks() []int {
	var out []int
	for n := w.FromIndex / entriesPerTile / tilesPerChunk; n*tilesPerChunk*entriesPerTile < w.ToIndex; n++ {
		out = append(out, int(n))
	}
	return out
}

// chunkTiles returns the first data tile of chunk n that the window covers,
// and how many it covers.
func (w *window) chunkTiles(n int) (first int64, count int) {
	end := (w.ToIndex + entriesPerTile - 1) / entriesPerTile
	first = max(int64(n)*tilesPerChunk, w.FromIndex/entriesPerTile)
	last := min(int64(n+1)*tilesPerChunk, end)
	return first, int(max(last-first, 0))
}

// zips resolves the -zips flag for the window: "all", or a selection of its
// chunks, see listZips. Chunks are named as the zips of an archive are.
func (w *window) zips(ctx context.Context, spec string) ([]string, error) {
	in := map[string]bool{}
	var all []string
	for _, n := range w.chunks() {
		name := fmt.Sprintf("%03d.zip", n)
		in[name] = true
		all = append(all, name)
	}
	if spec == "all" {
		return all, nil
	}
	names, err := listZips(ctx, "", spec)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if !in[name] {
			return nil, fmt.Errorf("%s is not part of the entries %d to %d of the log, which are in %v", name, w.FromIndex, w.ToIndex, all)
		}
	}
	return names, nil
}

// issuerCache holds the issuers of the entries read so far: a live log does
// not list its issuers.
type issuerCache struct {
	engines []engine

	mu    sync.Mutex
	certs []*cert
	// set holds certs. It is replaced, not changed, when an issuer is added:
	// entries are being diagnosed with it.
	set *issuerSet
}

func newIssuerCache(engines []engine) *issuerCache {
	return &issuerCache{engines: engines, set: newIssuerSet(nil, engines)}
}

// all returns every issuer so far.
func (c *issuerCache) all() *issuerSet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.set
}

// add adds the certificates that are new, and returns every issuer so far.
func (c *issuerCache) add(certs map[[sha256.Size]byte][]byte) *issuerSet {
	c.mu.Lock()
	defer c.mu.Unlock()
	added := false
	for fp, der := range certs {
		if _, ok := c.set.byFP[fp]; !ok {
			c.certs = append(c.certs, parseIssuer(der))
			added = true
		}
	}
	if added {
		c.set = newIssuerSet(c.certs, c.engines)
	}
	return c.set
}

// liveRun reads the entries of a window of a live log.
type liveRun struct {
	window   *window
	log      liveLog
	throttle *throttle
	issuers  *issuerCache

	mu sync.Mutex
	// fetching holds the issuers that were asked to the log, so that each
	// one is only asked once.
	fetching map[[sha256.Size]byte]*issuerFetch
}

// issuerFetch is the fetch of an issuer, shared by the tiles that need it.
type issuerFetch struct {
	done chan struct{}
	der  []byte
	err  error
}

// issuer returns the issuer with fingerprint fp, from the log.
func (r *liveRun) issuer(ctx context.Context, fp [sha256.Size]byte) ([]byte, error) {
	r.mu.Lock()
	f, ok := r.fetching[fp]
	if !ok {
		f = &issuerFetch{done: make(chan struct{})}
		r.fetching[fp] = f
	}
	r.mu.Unlock()
	if !ok {
		f.der, f.err = r.log.issuer(ctx, fp)
		close(f.done)
	}
	<-f.done
	return f.der, f.err
}

// loadWindow returns the window stored in path. If there is none, it resolves
// it with find, and stores it.
func loadWindow(path, logURL string, since time.Duration, find func() (*window, error)) (*window, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		w, err := find()
		if err != nil {
			return nil, err
		}
		b, err := json.MarshalIndent(w, "", "  ")
		if err != nil {
			return nil, err
		}
		return w, writeFileAtomic(path, append(b, '\n'))
	}
	if err != nil {
		return nil, err
	}
	var w window
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if w.Log.URL != withSlash(logURL) || w.Since != since.String() {
		return nil, fmt.Errorf("%s was written by a run of %s with -since %s, not of %s with -since %s: use another -out", path, w.Log.URL, w.Since, withSlash(logURL), since)
	}
	log.Printf("window: using %s", path)
	return &w, nil
}

// newLiveRun prepares reading the log named by -log.
func newLiveRun(ctx context.Context, cfg *config, engines []engine) (*liveRun, error) {
	if _, err := url.ParseRequestURI(cfg.log); err != nil || !isURL(cfg.log) {
		return nil, fmt.Errorf("-log %q is not an HTTP(S) URL", cfg.log)
	}
	if cfg.since <= 0 {
		return nil, errors.New("-since must be positive")
	}
	if cfg.fetchers < 1 {
		return nil, errors.New("-fetchers must be at least 1")
	}
	if cfg.maxRate < 0 {
		return nil, errors.New("-max-entries-per-second cannot be negative")
	}
	r := &liveRun{
		throttle: newThrottle(cfg.fetchers, float64(cfg.maxRate)),
		issuers:  newIssuerCache(engines),
		fetching: map[[sha256.Size]byte]*issuerFetch{},
	}
	var err error
	r.window, err = loadWindow(filepath.Join(cfg.out, "window.json"), cfg.log, cfg.since, func() (*window, error) {
		logs, err := readLogList(ctx, cfg.logList)
		if err != nil {
			return nil, err
		}
		listed, err := findLog(logs, cfg.log)
		if err != nil {
			return nil, err
		}
		l, err := newLiveLog(listed, r.throttle)
		if err != nil {
			return nil, err
		}
		w, err := findWindow(ctx, l, cfg.since)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", listed.URL, err)
		}
		w.Log = *listed
		return w, nil
	})
	if err != nil {
		return nil, err
	}
	if r.log, err = newLiveLog(&r.window.Log, r.throttle); err != nil {
		return nil, err
	}
	w := r.window
	log.Printf("%s (%s, %s): entries %d to %d of %d, from %s to %s", w.Log.Name, w.Log.Kind, w.Log.State, w.FromIndex, w.ToIndex, w.TreeSize, w.FromEntry.Format(time.RFC3339), w.NewestEntry.Format(time.RFC3339))
	return r, nil
}

// issuersOf returns a set that holds the issuers of entries, fetching the
// ones that are neither in certs nor known yet.
func (r *liveRun) issuersOf(ctx context.Context, entries []entry, certs map[[sha256.Size]byte][]byte) (*issuerSet, error) {
	known := r.issuers.all()
	for i := range entries {
		for _, fp := range entries[i].chain {
			if _, ok := known.byFP[fp]; ok {
				continue
			}
			if _, ok := certs[fp]; ok {
				continue
			}
			der, err := r.issuer(ctx, fp)
			if err != nil {
				return nil, fmt.Errorf("entry %d: %w", entries[i].index, err)
			}
			if certs == nil {
				certs = map[[sha256.Size]byte][]byte{}
			}
			certs[fp] = der
		}
	}
	return r.issuers.add(certs), nil
}

// processChunk diagnoses the entries of one chunk of the window, as
// processZip does for a zip.
//
// The search for another chain can only go through the issuers this process
// has read so far. An entry it finds no other chain for is diagnosed again
// once the chunk is read, see tileSource.allIssuers.
func (a *analyzer) processChunk(ctx context.Context, cfg *config, r *liveRun, name string) (*summary, error) {
	start := time.Now()
	n, err := strconv.Atoi(strings.TrimSuffix(name, ".zip"))
	if err != nil {
		return nil, err
	}
	w := r.window
	first, tiles := w.chunkTiles(n)
	if cfg.maxTiles > 0 && tiles > cfg.maxTiles {
		tiles = cfg.maxTiles
	}
	requests, read, slowDowns := r.throttle.requests.Load(), r.throttle.bytes.Load(), r.throttle.slowDowns.Load()
	log.Printf("%s: %s, %d data tiles from entry %d", name, w.Log.Description, tiles, first*entriesPerTile)

	total, err := a.processTiles(ctx, cfg, &tileSource{
		name:  name,
		start: start,
		tiles: tiles,
		read: func(ctx context.Context, i int) ([]entry, *issuerSet, error) {
			entries, certs, err := r.log.tile(ctx, first+int64(i), w.ToIndex)
			if err != nil {
				return nil, nil, err
			}
			issuers, err := r.issuersOf(ctx, entries, certs)
			if err != nil {
				return nil, nil, err
			}
			return entries, issuers, nil
		},
		allIssuers: r.issuers.all,
	})
	if err != nil {
		return nil, err
	}
	log.Printf("%s: read %d MiB in %d requests, the log asked to slow down %d times, %d issuers so far", name, (r.throttle.bytes.Load()-read)>>20, r.throttle.requests.Load()-requests, r.throttle.slowDowns.Load()-slowDowns, len(r.issuers.all().byFP))
	return total, nil
}

// otherChainNotFound tells whether another chain was looked for, for a result
// of the entry, and none was found.
func (r *record) otherChainNotFound() bool {
	for k := range r.Results {
		if strings.HasSuffix(r.outcome(k), "fail_with_other_chain") {
			return true
		}
	}
	return false
}

// cloneEntry copies the entry, whose leaf points into the tile it was read
// from, so that the tile can be freed.
func cloneEntry(e *entry) entry {
	c := *e
	c.leaf = bytes.Clone(e.leaf)
	return c
}
