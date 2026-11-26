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
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// allOK tells whether every validator accepts the entry with every root set,
// and the entry passes the leaf checks.
func (r *record) allOK() bool {
	if len(r.Policy) > 0 {
		return false
	}
	for _, res := range r.Results {
		if res.Reason != reasonOK {
			return false
		}
	}
	return true
}

// What -detail keeps a record and an issuer chain for.
const (
	// detailDisagreements: the entries with a disagreement, see
	// record.disagreement, and the ones that fail a leaf check.
	detailDisagreements = "disagreements"
	// detailAll: every entry that is not accepted everywhere.
	detailAll = "all"
)

// disagreement tells whether there is a disagreement on the entry:
//   - with the source log, which accepted it, if any validator rejects it
//     with the roots of the source log,
//   - between lax509 and unlax509, if their outcomes with the TesseraCT roots
//     differ,
//   - between lax509 and sunlight, if sunlight rejects with the TesseraCT
//     roots a chain that lax509 accepts with them, as recorded. Chains that
//     neither accepts as recorded are common, and are only counted: the ones
//     whose root TesseraCT does not trust, and the ones that end with
//     another certificate of a trusted root.
func (r *record) disagreement() bool {
	for k, res := range r.Results {
		if strings.HasSuffix(k, "/"+setOGLog) && res.Reason != reasonOK {
			return true
		}
	}
	lax, unlax := laxEngine{}.name(), unlaxEngine{}.name()
	if s, ok := r.Results[keySunlightTesseract]; ok && s.Reason != reasonOK && r.Results[lax+"/"+setTesseract].Reason == reasonOK {
		return true
	}
	return r.outcome(lax+"/"+setTesseract) != r.outcome(unlax+"/"+setTesseract)
}

// detailed tells whether the entry gets a record, and its errors and issuer
// chain a place in summaries. Other entries are only counted.
func (r *record) detailed(all bool) bool {
	if r.allOK() {
		return false
	}
	return all || len(r.Policy) > 0 || r.disagreement()
}

// outcome names the result stored under key, see outcome.
func (r *record) outcome(key string) string {
	return outcome(key, r.Results[key], len(r.Chain) > 0)
}

// name is the combination of the outcomes of every validator for the entry.
// Entries are counted by name, so every entry is in exactly one bucket.
//
// It lists the results in order, as "<validator>/<root set>=<outcome>". If the
// entry fails leaf checks, it ends with them, as in
// "policy=notafter_too_late+no_server_auth".
func (r *record) name() string {
	keys := make([]string, 0, len(r.Results))
	for k := range r.Results {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(r.outcome(k))
	}
	if len(r.Policy) > 0 {
		b.WriteString(" policy=" + strings.Join(r.Policy, "+"))
	}
	return b.String()
}

// errors lists the errors of the results of the entry, in order, as
// "<validator>/<root set>: <error>".
func (r *record) errors() []string {
	var out []string
	for k, res := range r.Results {
		if res.Reason != reasonOK && res.Err != "" {
			out = append(out, k+": "+res.Err)
		}
	}
	sort.Strings(out)
	return out
}

// certRef points to a certificate.
type certRef struct {
	SHA256 string `json:"sha256"`
	CrtSh  string `json:"crtsh"`
}

func newCertRef(fp string) certRef {
	return certRef{SHA256: fp, CrtSh: "https://crt.sh/?sha256=" + fp}
}

// mergeDelayMonitorRoot is the fingerprint of the root of Chrome's Merge Delay
// Monitor, which logs test certificates to monitor CT logs.
//
// It signs each of its precertificates with a new precertificate signing
// certificate: thousands of issuer chains that only differ by it. Summaries
// leave these certificates out, see record.chainKey.
const mergeDelayMonitorRoot = "86d8219c7e2b6009e37eb14356268489b81379e076e8f372e3dde8c162a34134"

// unlistedPreIssuer tells whether summaries leave the precertificate signing
// certificate of the entry out of its issuer chain.
func (r *record) unlistedPreIssuer() bool {
	n := len(r.Chain)
	return r.PreIssuer && n > 1 && r.Chain[n-1] == mergeDelayMonitorRoot
}

// chainKey identifies the issuer chain of the entry in summaries: entries
// with the same key are counted together.
func (r *record) chainKey() string {
	if r.unlistedPreIssuer() {
		return "pre-issuer," + strings.Join(r.Chain[1:], ",")
	}
	return strings.Join(r.Chain, ",")
}

// chainStats counts the entries of a bucket that share an issuer chain.
type chainStats struct {
	// Count is the number of entries that have this issuer chain.
	Count int64 `json:"count"`
	// UnlistedPreIssuers is set when the chains of the entries start with a
	// precertificate signing certificate that is not part of Intermediates,
	// because each entry has its own. See mergeDelayMonitorRoot.
	UnlistedPreIssuers bool `json:"unlisted_pre_issuers,omitempty"`
	// Intermediates and Root are the issuer chain the entries share, as the
	// log recorded it: the intermediates from the issuer of the leaf up, then
	// the root. Root is missing if the chain was recorded without one.
	Intermediates []certRef `json:"intermediates"`
	Root          *certRef  `json:"root,omitempty"`
	// Example is one of the entries: the one with the lowest index. Its leaf
	// is its own, unlike its chain.
	Example *record `json:"example"`
	// ExampleCrtSh links to the leaf of Example.
	ExampleCrtSh string `json:"example_crtsh"`
}

// describe fills the fields derived from Example.
func (c *chainStats) describe() {
	issuers := c.Example.Chain
	c.UnlistedPreIssuers = c.Example.unlistedPreIssuer()
	if c.UnlistedPreIssuers {
		issuers = issuers[1:]
	}
	c.Intermediates, c.Root = make([]certRef, 0, len(issuers)), nil
	if n := len(issuers); n > 0 && c.Example.Root != nil && c.Example.Root.SelfSigned {
		root := newCertRef(issuers[n-1])
		c.Root, issuers = &root, issuers[:n-1]
	}
	for _, fp := range issuers {
		c.Intermediates = append(c.Intermediates, newCertRef(fp))
	}
	c.ExampleCrtSh = newCertRef(c.Example.Leaf).CrtSh
}

// bucket counts the entries that share a combination of outcomes.
type bucket struct {
	Count int64 `json:"count"`
	// Errors counts the errors of the entries, see record.errors. It is left
	// out, with DistinctChains and Chains, for the entries that are only
	// counted, see record.detailed.
	Errors map[string]int64 `json:"errors,omitempty"`
	// DistinctChains is the number of distinct issuer chains in the bucket.
	DistinctChains int `json:"distinct_chains,omitempty"`
	// Chains lists every distinct issuer chain, most frequent first.
	Chains []*chainStats `json:"chains,omitempty"`

	chains map[string]*chainStats
}

// summary aggregates diagnoses. It is not safe for concurrent use.
type summary struct {
	Zips      []string          `json:"zips"`
	GoVersion string            `json:"go_version"`
	Config    map[string]string `json:"config"`
	// Entries is the number of entries read. Diagnosed + Skipped = Entries.
	Entries   int64 `json:"entries"`
	Diagnosed int64 `json:"diagnosed"`
	// Skipped counts the entries left out by sampling.
	Skipped int64 `json:"skipped"`
	// AllOK counts the diagnosed entries that every validator accepts with
	// every root set.
	AllOK int64 `json:"all_ok"`
	// Buckets counts the diagnosed entries by combination of outcomes, see
	// record.name. Every diagnosed entry is in exactly one.
	Buckets map[string]*bucket `json:"buckets"`
}

func newSummary() *summary {
	return &summary{Config: map[string]string{}, Buckets: map[string]*bucket{}}
}

func (s *summary) bucket(key string) *bucket {
	b, ok := s.Buckets[key]
	if !ok {
		b = &bucket{Errors: map[string]int64{}, chains: map[string]*chainStats{}}
		s.Buckets[key] = b
	}
	return b
}

func (b *bucket) addChain(count int64, example *record) {
	key := example.chainKey()
	c, ok := b.chains[key]
	if !ok {
		c = &chainStats{}
		b.chains[key] = c
	}
	c.Count += count
	if c.Example == nil || example.Index < c.Example.Index {
		c.Example = example
	}
}

// add counts a diagnosed entry. If detail is set, see record.detailed, it
// also keeps its errors and its issuer chain.
func (s *summary) add(r *record, detail bool) {
	s.Diagnosed++
	b := s.bucket(r.name())
	b.Count++
	if r.allOK() {
		s.AllOK++
	}
	if !detail {
		return
	}
	for _, e := range r.errors() {
		b.Errors[e]++
	}
	b.addChain(1, r)
}

// merge adds the counts of o to s.
func (s *summary) merge(o *summary) {
	s.Zips = append(s.Zips, o.Zips...)
	sort.Strings(s.Zips)
	s.Entries += o.Entries
	s.Diagnosed += o.Diagnosed
	s.Skipped += o.Skipped
	s.AllOK += o.AllOK
	for key, ob := range o.Buckets {
		b := s.bucket(key)
		b.Count += ob.Count
		for k, v := range ob.Errors {
			b.Errors[k] += v
		}
		for _, c := range ob.chains {
			b.addChain(c.Count, c.Example)
		}
	}
}

// finalize prepares the summary for marshalling.
func (s *summary) finalize() {
	for _, b := range s.Buckets {
		b.Chains = b.Chains[:0]
		for _, c := range b.chains {
			c.describe()
			b.Chains = append(b.Chains, c)
		}
		sort.Slice(b.Chains, func(i, j int) bool {
			if b.Chains[i].Count != b.Chains[j].Count {
				return b.Chains[i].Count > b.Chains[j].Count
			}
			return b.Chains[i].Example.Index < b.Chains[j].Example.Index
		})
		b.DistinctChains = len(b.Chains)
	}
}

func (s *summary) write(path string) error {
	s.finalize()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}

func readSummary(path string) (*summary, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := parseSummary(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// parseSummary parses a summary written by summary.write.
func parseSummary(data []byte) (*summary, error) {
	s := newSummary()
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	for _, bk := range s.Buckets {
		if bk.Errors == nil {
			bk.Errors = map[string]int64{}
		}
		bk.chains = map[string]*chainStats{}
		for _, c := range bk.Chains {
			bk.chains[c.Example.chainKey()] = c
		}
	}
	return s, nil
}

// print writes the counts of the summary as text.
func (s *summary) print(w io.Writer) {
	pct := func(n int64) string {
		if s.Diagnosed == 0 {
			return ""
		}
		return fmt.Sprintf("%8.4f%%", 100*float64(n)/float64(s.Diagnosed))
	}
	fmt.Fprintf(w, "zips: %d, entries: %d, diagnosed: %d, skipped by sampling: %d\n", len(s.Zips), s.Entries, s.Diagnosed, s.Skipped)
	fmt.Fprintf(w, "accepted by every validator with every root set: %d %s\n", s.AllOK, pct(s.AllOK))

	fmt.Fprintln(w, "\nOutcomes, of the diagnosed entries:")
	keys := make([]string, 0, len(s.Buckets))
	for k := range s.Buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if s.Buckets[keys[i]].Count != s.Buckets[keys[j]].Count {
			return s.Buckets[keys[i]].Count > s.Buckets[keys[j]].Count
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		b := s.Buckets[k]
		fmt.Fprintf(w, "  %12d %s  %s", b.Count, pct(b.Count), k)
		if n := len(b.chains); n > 0 {
			fmt.Fprintf(w, "  (%d distinct issuer chains)", n)
		}
		fmt.Fprintln(w)
	}
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// recordWriter writes the records of the entries that are not accepted
// everywhere, as gzipped JSON lines. It is safe for concurrent use.
type recordWriter struct {
	path string
	mu   sync.Mutex
	f    *os.File
	buf  *bufio.Writer
	gz   *gzip.Writer
	enc  *json.Encoder
	err  error
}

// newRecordWriter writes to path + ".tmp" until close renames it to path.
func newRecordWriter(path string) (*recordWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.Create(path + ".tmp")
	if err != nil {
		return nil, err
	}
	w := &recordWriter{path: path, f: f, buf: bufio.NewWriterSize(f, 1<<20)}
	w.gz = gzip.NewWriter(w.buf)
	w.enc = json.NewEncoder(w.gz)
	return w, nil
}

func (w *recordWriter) write(r *record) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err == nil {
		w.err = w.enc.Encode(r)
	}
}

// close flushes the records, and makes them visible under their final name
// if commit is set.
func (w *recordWriter) close(commit bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, f := range []func() error{w.gz.Close, w.buf.Flush, w.f.Close} {
		if err := f(); err != nil && w.err == nil {
			w.err = err
		}
	}
	if w.err != nil || !commit {
		_ = os.Remove(w.path + ".tmp")
		return w.err
	}
	return os.Rename(w.path+".tmp", w.path)
}
