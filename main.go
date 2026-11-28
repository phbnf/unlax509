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

// Command unlax509 measures what TesseraCT would stop accepting if it verified
// certificate chains with crypto/x509 instead of its lax509 fork.
//
// It replays the entries of an archived RFC 6962 CT log, or the latest entries
// of a log that is still served, through four validators, with two sets of
// trusted roots, and explains every rejection. See README.md.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
)

type config struct {
	archive        string
	zips           string
	out            string
	workers        int
	ogLogRoots     string
	tesseractRoots string
	ctgo           bool
	sunlight       bool
	shortcut       bool
	serverAuth     bool
	samplePerClass int
	sampleFraction float64
	maxTiles       int
	readahead      int
	expectGo       string
	cpuProfile     string
	detail         string
	convertV8      string

	// A live log, instead of an archive: see live.go.
	log         string
	since       time.Duration
	logList     string
	fetchers    int
	maxRate     int
	printChunks bool
	listLogs    bool
	// window is the part of the live log the run covers. It is set by run.
	window *window
}

// What an archive run reads when the flags do not tell.
const (
	defaultArchive    = "https://storage.googleapis.com/archives.certificate.transparency.goog/ct.googleapis.com/logs/us1/argon2026h1"
	defaultOGLogRoots = "https://ct.googleapis.com/logs/us1/argon2026h2/ct/v1/get-roots"
)

// summaryFormat is the version of the output: the names of the root sets and
// of the outcomes, and the layout of summaries and records. Bump it when they
// change, so that formats are not mixed in an output directory.
const summaryFormat = "9"

// settings returns the options that change the results. A run can only be
// resumed in an output directory produced with the same ones.
func (c *config) settings() map[string]string {
	m := map[string]string{
		"archive":             c.archive,
		"og-log-roots":        c.ogLogRoots,
		"tesseract-roots":     c.tesseractRoots,
		"ctgo":                strconv.FormatBool(c.ctgo),
		"shortcut":            strconv.FormatBool(c.shortcut),
		"detail":              c.detail,
		"require-server-auth": strconv.FormatBool(c.serverAuth),
		"sample-per-class":    strconv.Itoa(c.samplePerClass),
		"sample-fraction":     strconv.FormatFloat(c.sampleFraction, 'g', -1, 64),
		"max-tiles":           strconv.Itoa(c.maxTiles),
		"go":                  runtime.Version(),
		"summary-format":      summaryFormat,
	}
	if c.sunlight {
		// Only when it is on: the settings of the runs made before there
		// was such a validator do not have it.
		m["sunlight"] = "true"
	}
	if c.window != nil {
		// The entries come from a live log, not from an archive.
		delete(m, "archive")
		m["log"] = c.window.Log.URL
		m["from-index"] = strconv.FormatInt(c.window.FromIndex, 10)
		m["to-index"] = strconv.FormatInt(c.window.ToIndex, 10)
	}
	return m
}

func main() {
	var cfg config
	flag.StringVar(&cfg.archive, "archive", "", "ct-archive of the log to replay: a directory, or an HTTP(S) URL, holding NNN.zip files (default \""+defaultArchive+"\", unless -log is set)")
	flag.StringVar(&cfg.log, "log", "", "instead of an archive, read the latest entries of this log, which is still served: its url in the log list if it is an RFC 6962 log, its monitoring_url if it is a static one. See -since")
	flag.DurationVar(&cfg.since, "since", 7*24*time.Hour, "with -log, read the entries that are at most this much older than the last entry of the log. The entries are chosen once, and written to window.json in -out")
	flag.StringVar(&cfg.logList, "log-list", "https://www.gstatic.com/ct/log_list/v3/log_list.json", "log list that describes the log of -log, and that -list-logs lists: a URL or a file")
	flag.IntVar(&cfg.fetchers, "fetchers", 8, "with -log, number of requests to the log in flight")
	flag.IntVar(&cfg.maxRate, "max-entries-per-second", 2000, "with -log, read at most this many entries per second from the log, 0 for no limit. Whatever the limit, when the log answers 429, 5xx or another status that is not an answer to the request, or does not answer, every request waits, for as long as the log asks with Retry-After, and the rate halves. It comes back slowly once the log answers")
	flag.BoolVar(&cfg.printChunks, "print-chunks", false, "with -log, choose the entries to read, print the numbers of the chunks they are in, to pass to -zips, and exit")
	flag.BoolVar(&cfg.listLogs, "list-logs", false, "print the name, the URL, to pass to -log, and the kind, static or rfc6962, of the logs of the log list that are usable, and exit")
	flag.StringVar(&cfg.zips, "zips", "", `zips to process: "all", or numbers and inclusive ranges such as "0,84,160-167". With -log, chunks: chunk N holds the entries that zip N of an archive of the log would`)
	flag.StringVar(&cfg.out, "out", "", "output directory. Zips it already holds a summary for are skipped")
	flag.IntVar(&cfg.workers, "workers", runtime.NumCPU(), "number of entries verified in parallel")
	flag.StringVar(&cfg.ogLogRoots, "og-log-roots", "", "get-roots response of the source log: a URL or a file. The og_log_roots set is made of these roots and of the self-signed issuers of the archive (default \""+defaultOGLogRoots+"\", or the get-roots endpoint of the log of -log)")
	flag.StringVar(&cfg.tesseractRoots, "tesseract-roots", "https://plumbersarms2025h2.prod.certificate.transparency.goog/ct/v1/get-roots", "get-roots response of the TesseraCT log whose roots make the tesseract set: a URL or a file")
	flag.BoolVar(&cfg.ctgo, "ctgo", true, "also validate with certificate-transparency-go, as a reference")
	flag.BoolVar(&cfg.sunlight, "sunlight", true, "also validate with the chain verifier of FiloSottile/sunlight#80, with both root sets. Output directories written before this flag existed can only be resumed with -sunlight=false")
	flag.BoolVar(&cfg.shortcut, "shortcut", false, "do not verify again with the tesseract roots when the chain is valid and its root is one of them: assume it is accepted. Faster, but an assumption")
	flag.BoolVar(&cfg.serverAuth, "require-server-auth", true, "report leaves without the ServerAuth EKU, which TesseraCT rejects in production")
	flag.IntVar(&cfg.samplePerClass, "sample-per-class", 0, "if > 0, only diagnose this many entries per zip for each (issuer chain, leaf signature algorithm, cert or precert), plus -sample-fraction of the rest")
	flag.Float64Var(&cfg.sampleFraction, "sample-fraction", 0.01, "with -sample-per-class, fraction of the remaining entries to diagnose")
	flag.IntVar(&cfg.maxTiles, "max-tiles", 0, "if > 0, only read this many data tiles per zip. For smoke tests")
	flag.IntVar(&cfg.readahead, "readahead", 4, "number of 8 MiB blocks to fetch ahead when reading a remote zip")
	flag.StringVar(&cfg.expectGo, "expect-go", "go1.26.10", "Go version to run with: crypto/x509 is what is being tested, so it has to be the one TesseraCT ships. Empty accepts any")
	flag.StringVar(&cfg.cpuProfile, "cpuprofile", "", "write a CPU profile to this file")
	flag.StringVar(&cfg.detail, "detail", detailDisagreements, `entries to write a record for, and to list the issuer chains of: "disagreements", the ones on which the validators disagree or that fail a leaf check, or "all", every one that is not accepted everywhere. Other entries are only counted`)
	flag.StringVar(&cfg.convertV8, "convert-format8", "", "instead of replaying a log, convert this output directory, written with format 8 of this tool, to the current format, into -out. See README.md")
	flag.Parse()

	if cfg.convertV8 != "" {
		if cfg.out == "" || flag.NArg() != 0 {
			flag.Usage()
			os.Exit(2)
		}
		if err := convertV8(cfg.convertV8, cfg.out); err != nil {
			log.Fatal(err)
		}
		return
	}
	if cfg.printChunks && cfg.zips == "" {
		cfg.zips = "all"
	}
	if flag.NArg() != 0 || (!cfg.listLogs && (cfg.zips == "" || cfg.out == "")) {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := profiled(cfg.cpuProfile, func() error { return run(ctx, &cfg) }); err != nil {
		log.Fatal(err)
	}
}

// profiled runs f, writing a CPU profile to path if it is set.
func profiled(path string, f func() error) error {
	if path == "" {
		return f()
	}
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	if err := pprof.StartCPUProfile(out); err != nil {
		return err
	}
	defer pprof.StopCPUProfile()
	return f()
}

func run(ctx context.Context, cfg *config) error {
	if cfg.expectGo != "" && runtime.Version() != cfg.expectGo {
		return fmt.Errorf("running with %s, want %s: set GOTOOLCHAIN=%s, or pass -expect-go to test another crypto/x509", runtime.Version(), cfg.expectGo, cfg.expectGo)
	}
	if cfg.detail != detailDisagreements && cfg.detail != detailAll {
		return fmt.Errorf("-detail must be %q or %q", detailDisagreements, detailAll)
	}
	if cfg.workers < 1 {
		return errors.New("-workers must be at least 1")
	}
	if cfg.listLogs {
		return listLogs(ctx, cfg.logList, os.Stdout)
	}
	if err := os.MkdirAll(cfg.out, 0o755); err != nil {
		return err
	}

	engines := []engine{laxEngine{}, unlaxEngine{}}
	var live *liveRun
	switch {
	case cfg.log != "" && cfg.archive != "":
		return errors.New("-log and -archive cannot be used together")
	case cfg.log != "":
		var err error
		if live, err = newLiveRun(ctx, cfg, engines); err != nil {
			return err
		}
		cfg.window = live.window
		if cfg.ogLogRoots == "" {
			cfg.ogLogRoots = live.window.Log.getRootsURL()
		}
	case cfg.printChunks:
		return errors.New("-print-chunks needs -log")
	default:
		if cfg.archive == "" {
			cfg.archive = defaultArchive
		}
		if cfg.ogLogRoots == "" {
			cfg.ogLogRoots = defaultOGLogRoots
		}
	}
	if err := checkSettings(filepath.Join(cfg.out, "run.json"), cfg.settings()); err != nil {
		return err
	}

	ogLog, err := loadRoots(ctx, cfg.ogLogRoots, filepath.Join(cfg.out, "roots-og-log.json"))
	if err != nil {
		return err
	}
	tesseract, err := loadRoots(ctx, cfg.tesseractRoots, filepath.Join(cfg.out, "roots-tesseract.json"))
	if err != nil {
		return err
	}
	a := &analyzer{
		engines:           engines,
		ogLogListed:       ogLog,
		tesseract:         newRootSet(setTesseract, tesseract, engines),
		useCTGo:           cfg.ctgo,
		useSunlight:       cfg.sunlight,
		tesseractListed:   tesseract,
		shortcut:          cfg.shortcut,
		requireServerAuth: cfg.serverAuth,
	}
	log.Printf("%s: %d, of which crypto/x509 cannot parse %d", a.tesseract.name, len(a.tesseract.byFP), a.tesseract.unparsable)

	var zips []string
	if live != nil {
		// A live log does not list its issuers: its roots are the ones it
		// lists. They are the same for every chunk.
		if t := live.window.Log.TemporalInterval; t != nil {
			a.notAfterStart, a.notAfterLimit = &t.StartInclusive, &t.EndExclusive
		}
		a.setOGLogRoots(newIssuerSet(nil, engines))
		log.Printf("%s: %d, of which crypto/x509 cannot parse %d", a.ogLog.name, len(a.ogLog.byFP), a.ogLog.unparsable)
		zips, err = live.window.zips(ctx, cfg.zips)
	} else {
		zips, err = listZips(ctx, cfg.archive, cfg.zips)
	}
	if err != nil {
		return err
	}
	if cfg.printChunks {
		for _, n := range live.window.chunks() {
			fmt.Println(n)
		}
		return nil
	}
	for _, name := range zips {
		if err := ctx.Err(); err != nil {
			return err
		}
		done := summaryPath(cfg.out, name)
		if _, err := os.Stat(done); err == nil {
			log.Printf("%s: already done, skipping", name)
			continue
		}
		var s *summary
		if live != nil {
			s, err = a.processChunk(ctx, cfg, live, name)
		} else {
			s, err = a.processZip(ctx, cfg, name)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := s.write(done); err != nil {
			return err
		}
		// Keep the total up to date: the run can be stopped at any time.
		if _, err := writeTotal(cfg.out, cfg.settings()); err != nil {
			return err
		}
	}

	total, err := writeTotal(cfg.out, cfg.settings())
	if err != nil {
		return err
	}
	total.print(os.Stdout)
	return nil
}

// writeTotal adds up the summaries of every zip the output directory holds,
// not only the ones of this invocation, into summary.json and summary.txt.
// settings are the ones of the run.
func writeTotal(out string, settings map[string]string) (*summary, error) {
	paths, err := filepath.Glob(filepath.Join(out, "[0-9][0-9][0-9].summary.json"))
	if err != nil {
		return nil, err
	}
	total := newSummary()
	total.GoVersion = settings["go"]
	total.Config = settings
	for _, p := range paths {
		s, err := readSummary(p)
		if err != nil {
			return nil, err
		}
		total.merge(s)
	}
	if err := total.write(filepath.Join(out, "summary.json")); err != nil {
		return nil, err
	}
	var text bytes.Buffer
	total.print(&text)
	if err := writeFileAtomic(filepath.Join(out, "summary.txt"), text.Bytes()); err != nil {
		return nil, err
	}
	return total, nil
}

func summaryPath(out, zipName string) string {
	return filepath.Join(out, strings.TrimSuffix(zipName, ".zip")+".summary.json")
}

// checkSettings records the settings of the run in path, or checks that they
// are the ones recorded there.
func checkSettings(path string, settings map[string]string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			return err
		}
		return writeFileAtomic(path, append(b, '\n'))
	}
	if err != nil {
		return err
	}
	var previous map[string]string
	if err := json.Unmarshal(b, &previous); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if !reflect.DeepEqual(previous, settings) {
		return fmt.Errorf("%s was written by a run with other settings (%v, now %v): results cannot be mixed, use another -out", path, previous, settings)
	}
	return nil
}

// sampler picks the entries to diagnose: a few per class of entries that are
// likely to behave the same, and a random fraction of the others.
type sampler struct {
	perClass int
	fraction float64

	mu   sync.Mutex
	seen map[[sha256.Size]byte]int
}

func newSampler(perClass int, fraction float64) *sampler {
	if perClass <= 0 {
		return nil
	}
	return &sampler{perClass: perClass, fraction: fraction, seen: map[[sha256.Size]byte]int{}}
}

func (s *sampler) take(e *entry, leaf *cert) bool {
	if s == nil || leaf.err != nil {
		return true
	}
	// Chosen by index, so that the same entries are picked on every run.
	if float64(splitmix64(uint64(e.index))>>11)/(1<<53) < s.fraction {
		return true
	}
	h := sha256.New()
	for _, fp := range e.chain {
		h.Write(fp[:])
	}
	kind := byte(0)
	if e.precert {
		kind = 1
	}
	h.Write([]byte{byte(leaf.x.SignatureAlgorithm), kind})
	class := [sha256.Size]byte(h.Sum(nil))

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[class] >= s.perClass {
		return false
	}
	s.seen[class]++
	return true
}

func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// tileSource provides the entries of one zip, or of one chunk of a live log, a
// data tile at a time.
type tileSource struct {
	// name is the name of the zip, such as 052.zip.
	name string
	// start is when work on the zip started, for the rates that are logged.
	start time.Time
	// tiles is the number of data tiles.
	tiles int
	// read returns the entries of data tile i, which is not its index in the
	// log, and the issuers to diagnose them with.
	read func(ctx context.Context, i int) ([]entry, *issuerSet, error)
	// allIssuers is set when read returns the issuers known at the time,
	// not every issuer of the log. It returns the ones known once every
	// tile is read. The entries for which no other chain is found are then
	// diagnosed again with these, so that whether one is found does not
	// depend on the order in which entries are read.
	allIssuers func() *issuerSet
}

// processZip diagnoses the entries of one zip. It writes the records of the
// entries that need detail, see record.detailed, and returns the summary.
func (a *analyzer) processZip(ctx context.Context, cfg *config, name string) (*summary, error) {
	start := time.Now()
	z, err := openZip(ctx, cfg.archive, name, rangeOpts{readahead: cfg.readahead})
	if err != nil {
		return nil, err
	}
	defer z.Close()

	meta, err := z.logMeta()
	if err != nil {
		return nil, err
	}
	a.notAfterStart, a.notAfterLimit = nil, nil
	if meta.TemporalInterval != nil {
		a.notAfterStart, a.notAfterLimit = &meta.TemporalInterval.StartInclusive, &meta.TemporalInterval.EndExclusive
	}

	issuers, err := loadIssuers(ctx, z, a.engines, cfg.workers)
	if err != nil {
		return nil, err
	}
	fromArchive := a.setOGLogRoots(issuers)
	tiles := z.dataTiles()
	if cfg.maxTiles > 0 && len(tiles) > cfg.maxTiles {
		tiles = tiles[:cfg.maxTiles]
	}
	log.Printf("%s: %s, %d issuers (crypto/x509 cannot parse %d), %d data tiles", name, meta.Description, len(issuers.byFP), issuers.unparsable, len(tiles))
	log.Printf("%s: %s: %d, of which %d are not in get-roots but self-signed issuers of the archive, and crypto/x509 cannot parse %d", name, a.ogLog.name, len(a.ogLog.byFP), fromArchive, a.ogLog.unparsable)

	total, err := a.processTiles(ctx, cfg, &tileSource{
		name:  name,
		start: start,
		tiles: len(tiles),
		read: func(_ context.Context, i int) ([]entry, *issuerSet, error) {
			f := tiles[i]
			index, _ := dataTileIndex(f.Name)
			data, err := readMember(f)
			if err != nil {
				return nil, nil, err
			}
			tile, err := parseTile(data, index*entriesPerTile)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			return tile, issuers, nil
		},
	})
	if err != nil {
		return nil, err
	}
	if z.remote != nil {
		log.Printf("%s: fetched %d MiB in %d requests", name, z.remote.bytes.Load()>>20, z.remote.requests.Load())
	}
	return total, nil
}

// processTiles diagnoses the entries of src. It writes the records of the
// entries that need detail, see record.detailed, and returns the summary.
func (a *analyzer) processTiles(ctx context.Context, cfg *config, src *tileSource) (*summary, error) {
	name, start := src.name, src.start
	records, err := newRecordWriter(filepath.Join(cfg.out, strings.TrimSuffix(name, ".zip")+".jsonl.gz"))
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = records.close(false)
		}
	}()

	var entries, notOK, recorded atomic.Int64
	stopProgress := make(chan struct{})
	defer close(stopProgress)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopProgress:
				return
			case <-t.C:
				n := entries.Load()
				log.Printf("%s: %d/%d entries, %.0f/s, %d not accepted everywhere, %d recorded", name, n, src.tiles*entriesPerTile, float64(n)/time.Since(start).Seconds(), notOK.Load(), recorded.Load())
			}
		}
	}()

	// account counts a diagnosed entry in s, and writes its record.
	account := func(s *summary, rec *record) {
		detail := rec.detailed(cfg.detail == detailAll)
		s.add(rec, detail)
		if !rec.allOK() {
			notOK.Add(1)
		}
		if detail {
			recorded.Add(1)
			records.write(rec)
		}
	}

	sample := newSampler(cfg.samplePerClass, cfg.sampleFraction)
	work := make(chan int)
	partials := make([]*summary, cfg.workers)
	// again holds, for each worker, the entries to diagnose again, see
	// tileSource.allIssuers.
	again := make([][]entry, cfg.workers)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		defer close(work)
		for i := range src.tiles {
			select {
			case work <- i:
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return nil
	})
	for w := range cfg.workers {
		s := newSummary()
		partials[w] = s
		g.Go(func() error {
			for i := range work {
				tile, issuers, err := src.read(gctx, i)
				if err != nil {
					return err
				}
				for j := range tile {
					e := &tile[j]
					s.Entries++
					entries.Add(1)
					leaf := parseLeaf(e.leaf)
					if !sample.take(e, leaf) {
						s.Skipped++
						continue
					}
					rec := a.diagnose(e, leaf, issuers)
					if src.allIssuers != nil && rec.otherChainNotFound() {
						again[w] = append(again[w], cloneEntry(e))
						continue
					}
					account(s, rec)
				}
				if err := gctx.Err(); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	if src.allIssuers != nil {
		issuers, n := src.allIssuers(), 0
		g, gctx := errgroup.WithContext(ctx)
		for w := range cfg.workers {
			n += len(again[w])
			g.Go(func() error {
				for i := range again[w] {
					if err := gctx.Err(); err != nil {
						return err
					}
					e := &again[w][i]
					account(partials[w], a.diagnose(e, parseLeaf(e.leaf), issuers))
				}
				return nil
			})
		}
		log.Printf("%s: diagnosing %d entries again, for which no other chain was found, with the %d issuers read", name, n, len(issuers.byFP))
		if err := g.Wait(); err != nil {
			return nil, err
		}
	}

	total := newSummary()
	total.Zips = []string{name}
	total.GoVersion = runtime.Version()
	total.Config = cfg.settings()
	for _, s := range partials {
		total.merge(s)
	}
	committed = true
	if err := records.close(true); err != nil {
		return nil, err
	}
	elapsed := time.Since(start)
	log.Printf("%s: done: %d entries in %s (%.0f/s), %d diagnosed, %d not accepted everywhere, %d recorded", name, total.Entries, elapsed.Round(time.Second), float64(total.Entries)/elapsed.Seconds(), total.Diagnosed, total.Diagnosed-total.AllOK, recorded.Load())
	return total, nil
}

// loadIssuers reads and parses every issuer of the zip. The archive stores
// the issuers of the whole log in each zip.
func loadIssuers(ctx context.Context, z *zipArchive, engines []engine, workers int) (*issuerSet, error) {
	fps, err := z.issuerFingerprints()
	if err != nil {
		return nil, err
	}
	certs := make([]*cert, len(fps))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(workers)
	for i, fp := range fps {
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				return err
			}
			name := fmt.Sprintf("issuer/%x", fp)
			der, err := z.read(name)
			if err != nil {
				return err
			}
			if sha256.Sum256(der) != fp {
				return fmt.Errorf("%s: %s does not hash to its name", z.name, name)
			}
			certs[i] = parseIssuer(der)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return newIssuerSet(certs, engines), nil
}
