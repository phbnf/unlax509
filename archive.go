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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// entry is one log entry read from a data tile.
type entry struct {
	index int64
	// timestamp is when the log took the entry in, in milliseconds since
	// the epoch.
	timestamp uint64
	precert   bool
	// leaf is the certificate for an X.509 entry, and the precertificate as it
	// was submitted for a precert entry.
	leaf []byte
	// chain holds the fingerprints of the issuers the log recorded, from the
	// leaf's issuer to the root.
	chain [][sha256.Size]byte
}

// parseTile parses a c2sp.org/static-ct-api data tile. Entries archived from
// an RFC 6962 log carry no LeafIndex extension, so the index of the first
// entry has to be provided.
func parseTile(tile []byte, first int64) ([]entry, error) {
	var out []entry
	b := cryptobyte.String(tile)
	for i := int64(0); !b.Empty(); i++ {
		e := entry{index: first + i}
		var entryType uint16
		if !b.ReadUint64(&e.timestamp) || !b.ReadUint16(&entryType) {
			return nil, fmt.Errorf("entry %d: truncated header", e.index)
		}
		var leaf, ignore, fps cryptobyte.String
		switch entryType {
		case 0: // x509_entry
			if !b.ReadUint24LengthPrefixed(&leaf) {
				return nil, fmt.Errorf("entry %d: truncated certificate", e.index)
			}
		case 1: // precert_entry
			e.precert = true
			// issuer_key_hash, then the TBSCertificate.
			if !b.Skip(sha256.Size) || !b.ReadUint24LengthPrefixed(&ignore) {
				return nil, fmt.Errorf("entry %d: truncated precert entry", e.index)
			}
		default:
			return nil, fmt.Errorf("entry %d: unknown entry type %d", e.index, entryType)
		}
		// CtExtensions.
		if !b.ReadUint16LengthPrefixed(&ignore) {
			return nil, fmt.Errorf("entry %d: truncated extensions", e.index)
		}
		if e.precert && !b.ReadUint24LengthPrefixed(&leaf) {
			return nil, fmt.Errorf("entry %d: truncated precertificate", e.index)
		}
		if !b.ReadUint16LengthPrefixed(&fps) {
			return nil, fmt.Errorf("entry %d: truncated chain fingerprints", e.index)
		}
		if len(fps)%sha256.Size != 0 {
			return nil, fmt.Errorf("entry %d: chain fingerprints are %d bytes", e.index, len(fps))
		}
		e.leaf = leaf
		for len(fps) > 0 {
			var fp [sha256.Size]byte
			copy(fp[:], fps)
			e.chain = append(e.chain, fp)
			fps = fps[sha256.Size:]
		}
		out = append(out, e)
	}
	return out, nil
}

// dataTileIndex returns the index of the data tile stored under name, such as
// tile/data/x005/x505/024 or, for a partial tile, tile/data/x010/x966/801.p/240.
func dataTileIndex(name string) (int64, bool) {
	rest, ok := strings.CutPrefix(name, "tile/data/")
	if !ok {
		return 0, false
	}
	if i := strings.Index(rest, ".p/"); i >= 0 {
		rest = rest[:i]
	}
	var n int64
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		last := i == len(parts)-1
		if !last {
			if p, ok = strings.CutPrefix(p, "x"); !ok {
				return 0, false
			}
		}
		if len(p) != 3 {
			return 0, false
		}
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return 0, false
		}
		n = n*1000 + int64(v)
	}
	return n, true
}

// dataTilePath returns the name of the full data tile with index n, such as
// tile/data/x005/x505/024: the opposite of dataTileIndex.
func dataTilePath(n int64) string {
	path := fmt.Sprintf("%03d", n%1000)
	for n /= 1000; n > 0; n /= 1000 {
		path = fmt.Sprintf("x%03d/%s", n%1000, path)
	}
	return "tile/data/" + path
}

const entriesPerTile = 256

// zipArchive is one zip of a ct-archive, read from local disk or over HTTP.
type zipArchive struct {
	name   string
	r      *zip.Reader
	closer io.Closer
	remote *rangeReader
	byName map[string]*zip.File
}

// openZip opens name under base, which is a local directory or an HTTP(S) URL.
func openZip(ctx context.Context, base, name string, opts rangeOpts) (*zipArchive, error) {
	a := &zipArchive{name: name}
	var ra io.ReaderAt
	var size int64
	if isURL(base) {
		rr, err := newRangeReader(ctx, strings.TrimSuffix(base, "/")+"/"+name, opts)
		if err != nil {
			return nil, err
		}
		a.remote, ra, size = rr, rr, rr.size
	} else {
		f, err := os.Open(filepath.Join(base, name))
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		a.closer, ra, size = f, f, st.Size()
	}
	r, err := zip.NewReader(ra, size)
	if err != nil {
		a.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	a.r = r
	a.byName = make(map[string]*zip.File, len(r.File))
	for _, f := range r.File {
		a.byName[f.Name] = f
	}
	return a, nil
}

func (a *zipArchive) Close() {
	if a.closer != nil {
		_ = a.closer.Close()
	}
}

func (a *zipArchive) read(name string) ([]byte, error) {
	f, ok := a.byName[name]
	if !ok {
		return nil, fmt.Errorf("%s: no member %q", a.name, name)
	}
	return readMember(f)
}

func readMember(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	return b, nil
}

// dataTiles returns the data tiles of the zip, in the order they are stored,
// so that reading them in turn reads the zip front to back. If a tile is
// stored both in full and as a partial tile, only the full one is returned.
func (a *zipArchive) dataTiles() []*zip.File {
	full := map[int64]bool{}
	for _, f := range a.r.File {
		if i, ok := dataTileIndex(f.Name); ok && !strings.Contains(f.Name, ".p/") {
			full[i] = true
		}
	}
	var out []*zip.File
	for _, f := range a.r.File {
		i, ok := dataTileIndex(f.Name)
		if !ok || (full[i] && strings.Contains(f.Name, ".p/")) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// issuerFingerprints returns the fingerprints of the issuers stored in the zip.
func (a *zipArchive) issuerFingerprints() ([][sha256.Size]byte, error) {
	var out [][sha256.Size]byte
	for _, f := range a.r.File {
		h, ok := strings.CutPrefix(f.Name, "issuer/")
		if !ok || h == "" {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("%s: unexpected issuer name %q", a.name, f.Name)
		}
		out = append(out, [sha256.Size]byte(b))
	}
	return out, nil
}

// logMeta is the part of log.v3.json this tool uses.
type logMeta struct {
	Description      string `json:"description"`
	URL              string `json:"url"`
	TemporalInterval *struct {
		StartInclusive time.Time `json:"start_inclusive"`
		EndExclusive   time.Time `json:"end_exclusive"`
	} `json:"temporal_interval"`
}

func (a *zipArchive) logMeta() (*logMeta, error) {
	b, err := a.read("log.v3.json")
	if err != nil {
		return nil, err
	}
	var m logMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: log.v3.json: %w", a.name, err)
	}
	return &m, nil
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// listZips resolves the --zips flag: "all", or a comma separated list of zip
// numbers and inclusive ranges such as "0,84,160-167".
func listZips(ctx context.Context, base, spec string) ([]string, error) {
	if spec == "all" {
		return allZips(ctx, base)
	}
	var out []string
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 0 || b < a {
			return nil, fmt.Errorf("invalid zip selection %q", part)
		}
		for i := a; i <= b; i++ {
			out = append(out, fmt.Sprintf("%03d.zip", i))
		}
	}
	return out, nil
}

func allZips(ctx context.Context, base string) ([]string, error) {
	var out []string
	if !isURL(base) {
		matches, err := filepath.Glob(filepath.Join(base, "[0-9][0-9][0-9].zip"))
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			out = append(out, filepath.Base(m))
		}
		sort.Strings(out)
		return out, nil
	}
	b, err := httpGet(ctx, http.DefaultClient, strings.TrimSuffix(base, "/")+"/manifest.json", "")
	if err != nil {
		return nil, fmt.Errorf("--zips=all needs manifest.json: %w", err)
	}
	var m struct {
		Zips []struct {
			Name string `json:"name"`
		} `json:"zips"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	for _, z := range m.Zips {
		out = append(out, z.Name)
	}
	return out, nil
}

// rangeOpts tunes how a remote zip is read.
type rangeOpts struct {
	blockSize int64
	// readahead is the number of blocks fetched ahead of the one being read.
	readahead int
}

// rangeReader is an io.ReaderAt over an HTTP resource. It fetches fixed-size
// blocks with Range requests, reads ahead, and keeps the most recently used
// blocks in memory: archive/zip issues many small reads, and tiles are read
// front to back.
type rangeReader struct {
	ctx    context.Context
	client *http.Client
	url    string
	size   int64
	opts   rangeOpts

	mu     sync.Mutex
	blocks map[int64]*block
	tick   int64

	requests atomic.Int64
	bytes    atomic.Int64
}

type block struct {
	ready chan struct{}
	data  []byte
	err   error
	last  int64
}

func newRangeReader(ctx context.Context, url string, opts rangeOpts) (*rangeReader, error) {
	if opts.blockSize <= 0 {
		opts.blockSize = 8 << 20
	}
	r := &rangeReader{ctx: ctx, client: http.DefaultClient, url: url, opts: opts, blocks: map[int64]*block{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HEAD %s: %s", url, resp.Status)
	}
	if resp.ContentLength <= 0 {
		return nil, fmt.Errorf("HEAD %s: no Content-Length", url)
	}
	r.size = resp.ContentLength
	return r, nil
}

func (r *rangeReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	n := 0
	for n < len(p) && off < r.size {
		bi := off / r.opts.blockSize
		b := r.block(bi)
		<-b.ready
		if b.err != nil {
			return n, b.err
		}
		c := copy(p[n:], b.data[off-bi*r.opts.blockSize:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// block returns block bi, starting to fetch it and the blocks after it if
// they are not cached yet.
func (r *rangeReader) block(bi int64) *block {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tick++
	var want *block
	for i := int64(0); i <= int64(r.opts.readahead); i++ {
		if (bi+i)*r.opts.blockSize >= r.size {
			break
		}
		b, ok := r.blocks[bi+i]
		if !ok {
			b = &block{ready: make(chan struct{})}
			r.blocks[bi+i] = b
			go r.fetch(bi+i, b)
		}
		b.last = r.tick
		if i == 0 {
			want = b
		}
	}
	// Keep the blocks being read, the read-ahead window, and some slack for
	// readers that lag behind. A block evicted too early is fetched again.
	for capacity := 2*r.opts.readahead + 8; len(r.blocks) > capacity; {
		oldest, oldestTick := int64(-1), r.tick+1
		for i, b := range r.blocks {
			if b.last < oldestTick {
				oldest, oldestTick = i, b.last
			}
		}
		delete(r.blocks, oldest)
	}
	return want
}

func (r *rangeReader) fetch(bi int64, b *block) {
	defer close(b.ready)
	start := bi * r.opts.blockSize
	end := min(start+r.opts.blockSize, r.size) - 1
	b.data, b.err = httpGet(r.ctx, r.client, r.url, fmt.Sprintf("bytes=%d-%d", start, end))
	r.requests.Add(1)
	if b.err == nil && int64(len(b.data)) != end-start+1 {
		b.err = fmt.Errorf("GET %s bytes=%d-%d: got %d bytes", r.url, start, end, len(b.data))
	}
	if b.err != nil {
		// Do not cache failures: the next read tries again.
		r.mu.Lock()
		if r.blocks[bi] == b {
			delete(r.blocks, bi)
		}
		r.mu.Unlock()
		return
	}
	r.bytes.Add(int64(len(b.data)))
}

const userAgent = "unlax509 (+https://github.com/phbnf/unlax509)"

// httpGet fetches url, with an optional Range header, retrying transient
// failures.
func httpGet(ctx context.Context, client *http.Client, url, byteRange string) ([]byte, error) {
	var lastErr error
	for attempt := range 6 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(1<<attempt) * 500 * time.Millisecond):
			}
		}
		b, retry, err := httpGetOnce(ctx, client, url, byteRange)
		if err == nil {
			return b, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, lastErr
}

func httpGetOnce(ctx context.Context, client *http.Client, url, byteRange string) (body []byte, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	want := http.StatusOK
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
		want = http.StatusPartialContent
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ctx.Err() == nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retry, fmt.Errorf("GET %s %s: %s", url, byteRange, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, ctx.Err() == nil, fmt.Errorf("GET %s %s: %w", url, byteRange, err)
	}
	return b, false, nil
}
