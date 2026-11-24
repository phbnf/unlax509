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
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Conversion of an output directory written with format 8 of this tool to the
// current format.
//
// Format 8 named things differently, and nothing else: the results are the
// same. Logs replayed with format 8 are converted rather than replayed again.
//
//   - The root set of the source log was "argon_roots", its flag
//     "-argon-roots", its snapshot "roots-argon.json", and records said
//     "in_argon_get_roots".
//   - Reasons had no "fail_" prefix, and fail_path_mismatch was
//     "not_same_path".
//   - Outcomes were "<reason>", "<reason>+ok_without_root" or
//     "<reason>+ok_with_other_chain", and left what failed implicit.
//
// One thing cannot be recovered from the buckets that only hold a count: an
// entry the log recorded no issuer for has no last certificate to leave out,
// so its outcome with the tesseract_roots set has no fail_without_root. The
// conversion assumes that every entry of such a bucket has issuers. Buckets
// with records are checked against them.

const (
	setV8           = "argon_roots"
	settingRootsV8  = "argon-roots"
	snapshotRootsV8 = "roots-argon.json"
	fieldListedV8   = `"in_argon_get_roots"`
	fieldListed     = `"in_og_log_get_roots"`
	altSuffixV8     = "+ok_with_other_chain"
	noRootSuffixV8  = "+" + reasonOKWithoutRoot
)

// reasonsV8 maps the reasons of format 8 to the current ones.
var reasonsV8 = map[string]string{
	"ok":               reasonOK,
	"ok_without_root":  reasonOKWithoutRoot,
	"parse_error":      reasonParseError,
	"root_unloadable":  reasonRootUnloadable,
	"chain_invalid":    reasonChainInvalid,
	"sig_check_limit":  reasonSigCheckLimit,
	"not_same_path":    reasonPathMismatch,
	"root_not_trusted": reasonRootNotTrusted,
	"issuer_missing":   reasonIssuerMissing,
	"unexpected":       reasonUnexpected,
}

func reasonFromV8(r string) (string, error) {
	if n, ok := reasonsV8[r]; ok {
		return n, nil
	}
	return "", fmt.Errorf("unknown format 8 reason %q", r)
}

// keyFromV8 converts a "<validator>/<root set>" key.
func keyFromV8(key string) string {
	if validator, set, ok := strings.Cut(key, "/"); ok && set == setV8 {
		return validator + "/" + setOGLog
	}
	return key
}

// errFromV8 converts the error of a result. The error of reasonUnexpected
// starts with the reason it does not account for.
func errFromV8(msg string) string {
	prefix, rest, _ := strings.Cut(msg, ": ")
	if n, ok := reasonsV8[prefix]; ok && prefix != reasonOK {
		return strings.TrimSuffix(n+": "+rest, ": ")
	}
	return msg
}

func resultFromV8(r result) (result, error) {
	var err error
	if r.Reason, err = reasonFromV8(r.Reason); err != nil {
		return r, err
	}
	if r.WithRoot != "" {
		if r.WithRoot, err = reasonFromV8(r.WithRoot); err != nil {
			return r, err
		}
	}
	if r.AltErr != "" {
		if r.AltErr, err = reasonFromV8(r.AltErr); err != nil {
			return r, err
		}
	}
	r.Err = errFromV8(r.Err)
	return r, nil
}

// recordFromV8 converts a record in place. Its in_argon_get_roots field is
// renamed before it is parsed, see renameFieldsV8.
func recordFromV8(r *record) error {
	results := make(map[string]result, len(r.Results))
	for k, res := range r.Results {
		res, err := resultFromV8(res)
		if err != nil {
			return fmt.Errorf("entry %d: %s: %w", r.Index, k, err)
		}
		results[keyFromV8(k)] = res
	}
	r.Results = results
	return nil
}

// renameFieldsV8 renames the JSON fields of format 8 in data, so that it
// parses into the current types.
func renameFieldsV8(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte(fieldListedV8), []byte(fieldListed))
}

// outcomeFromV8 converts the outcome of the result stored under key, a
// current key. It assumes that the entry has issuers.
func outcomeFromV8(key, label string) (string, error) {
	var r result
	label, alt := strings.CutSuffix(label, altSuffixV8)
	if alt {
		r.Alt = []string{""}
	}
	var err error
	if withRoot, ok := strings.CutSuffix(label, noRootSuffixV8); ok {
		r.Reason = reasonOKWithoutRoot
		r.WithRoot, err = reasonFromV8(withRoot)
	} else {
		r.Reason, err = reasonFromV8(label)
	}
	if err != nil {
		return "", err
	}
	return outcome(key, r, true), nil
}

// bucketKeyFromV8 converts the name of a bucket, see record.name.
func bucketKeyFromV8(name string) (string, error) {
	var parts []string
	policy := ""
	for _, field := range strings.Split(name, " ") {
		key, label, ok := strings.Cut(field, "=")
		if !ok {
			return "", fmt.Errorf("bucket %q: unexpected field %q", name, field)
		}
		if key == "policy" {
			policy = " " + field
			continue
		}
		key = keyFromV8(key)
		label, err := outcomeFromV8(key, label)
		if err != nil {
			return "", fmt.Errorf("bucket %q: %w", name, err)
		}
		parts = append(parts, key+"="+label)
	}
	sort.Strings(parts)
	return strings.Join(parts, " ") + policy, nil
}

// errorKeyFromV8 converts a key of bucket.Errors, see record.errors.
func errorKeyFromV8(k string) string {
	key, msg, ok := strings.Cut(k, ": ")
	if !ok {
		return k
	}
	return keyFromV8(key) + ": " + errFromV8(msg)
}

// settingsFromV8 converts the settings of a run.
func settingsFromV8(old map[string]string) (map[string]string, error) {
	if f := old["summary-format"]; f != "8" {
		return nil, fmt.Errorf("summary-format is %q, want \"8\"", f)
	}
	settings := make(map[string]string, len(old))
	for k, v := range old {
		switch k {
		case settingRootsV8:
			k = "og-log-roots"
		case "summary-format":
			v = summaryFormat
		}
		settings[k] = v
	}
	return settings, nil
}

// summaryFromV8 converts a summary.
func summaryFromV8(old *summary) (*summary, error) {
	settings, err := settingsFromV8(old.Config)
	if err != nil {
		return nil, err
	}
	s := newSummary()
	s.Zips = old.Zips
	s.GoVersion = old.GoVersion
	s.Config = settings
	s.Entries, s.Diagnosed, s.Skipped, s.AllOK = old.Entries, old.Diagnosed, old.Skipped, old.AllOK
	for name, ob := range old.Buckets {
		key, err := bucketKeyFromV8(name)
		if err != nil {
			return nil, err
		}
		if _, ok := s.Buckets[key]; ok {
			return nil, fmt.Errorf("buckets collide after conversion: %q", key)
		}
		b := s.bucket(key)
		b.Count = ob.Count
		for k, v := range ob.Errors {
			b.Errors[errorKeyFromV8(k)] += v
		}
		for _, c := range ob.Chains {
			if err := recordFromV8(c.Example); err != nil {
				return nil, err
			}
			// The name of a record is exact. The one converted from the
			// bucket assumes issuers.
			if got := c.Example.name(); got != key {
				return nil, fmt.Errorf("bucket %q converts to %q, but its entry %d to %q", name, key, c.Example.Index, got)
			}
			b.addChain(c.Count, c.Example)
		}
	}
	return s, nil
}

func convertSummaryV8(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	old, err := parseSummary(renameFieldsV8(data))
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	s, err := summaryFromV8(old)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	return s.write(dst)
}

// convertRecordsV8 converts a file of records, keeping their order.
func convertRecordsV8(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	gz, err := gzip.NewReader(in)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	out, err := newRecordWriter(dst)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.close(err == nil); err == nil {
			err = cerr
		}
	}()
	lines := bufio.NewReader(gz)
	for n := 1; ; n++ {
		line, rerr := lines.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var r record
			if err := json.Unmarshal(renameFieldsV8(line), &r); err != nil {
				return fmt.Errorf("%s: line %d: %w", src, n, err)
			}
			if err := recordFromV8(&r); err != nil {
				return fmt.Errorf("%s: line %d: %w", src, n, err)
			}
			out.write(&r)
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return fmt.Errorf("%s: %w", src, rerr)
		}
	}
}

func copyFile(src, dst string, edit func([]byte) []byte) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if edit != nil {
		data = edit(data)
	}
	return writeFileAtomic(dst, data)
}

// convertV8 converts the output directory src, written with format 8, into
// dst, which must not hold anything yet. src is only read.
//
// The directories of the processes of a split run, p1, p2 and so on, are
// converted too. Totals are added up again from the converted zips, and
// checked against the ones of src. Other files, such as logs, are copied as
// they are.
func convertV8(src, dst string) error {
	if entries, err := os.ReadDir(dst); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s is not empty", dst)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}

	data, err := os.ReadFile(filepath.Join(src, "run.json"))
	if err != nil {
		return fmt.Errorf("not an output directory: %w", err)
	}
	var old map[string]string
	if err := json.Unmarshal(data, &old); err != nil {
		return fmt.Errorf("%s: run.json: %w", src, err)
	}
	settings, err := settingsFromV8(old)
	if err != nil {
		return fmt.Errorf("%s: run.json: %w", src, err)
	}
	if err := checkSettings(filepath.Join(dst, "run.json"), settings); err != nil {
		return err
	}

	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	zips := 0
	for _, e := range entries {
		name := e.Name()
		from, to := filepath.Join(src, name), filepath.Join(dst, name)
		isZipFile := func(suffix string) bool {
			ok, _ := filepath.Match("[0-9][0-9][0-9]"+suffix, name)
			return ok
		}
		switch {
		case e.IsDir():
			if ok, _ := filepath.Match("p[0-9]*", name); !ok {
				log.Printf("%s: not the directory of a process, left out", from)
				continue
			}
			err = convertV8(from, to)
		case name == "run.json", name == "summary.json", name == "summary.txt", strings.HasSuffix(name, ".tmp"):
			// Written above, added up again below, or left over.
		case isZipFile(".summary.json"):
			zips++
			err = convertSummaryV8(from, to)
		case isZipFile(".jsonl.gz"):
			err = convertRecordsV8(from, to)
		case name == snapshotRootsV8:
			err = copyFile(from, filepath.Join(dst, "roots-og-log.json"), nil)
		case name == "flags.txt":
			// The flags a launcher script passes to this tool.
			err = copyFile(from, to, func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte("-"+settingRootsV8+" "), []byte("-og-log-roots "))
			})
		default:
			err = copyFile(from, to, nil)
		}
		if err != nil {
			return err
		}
	}
	if zips == 0 {
		return nil
	}

	total, err := writeTotal(dst, settings)
	if err != nil {
		return err
	}
	// The totals of src, if it has any, have to convert to the same counts.
	data, err = os.ReadFile(filepath.Join(src, "summary.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prev, err := parseSummary(renameFieldsV8(data))
	if err != nil {
		return fmt.Errorf("%s: summary.json: %w", src, err)
	}
	want, err := summaryFromV8(prev)
	if err != nil {
		return fmt.Errorf("%s: summary.json: %w", src, err)
	}
	if len(want.Zips) != len(total.Zips) {
		// The totals of src are older than its zips: nothing to compare.
		log.Printf("%s: summary.json covers %d zips, the directory holds %d: totals not compared", src, len(want.Zips), len(total.Zips))
		return nil
	}
	if want.Entries != total.Entries || want.Diagnosed != total.Diagnosed || want.Skipped != total.Skipped || want.AllOK != total.AllOK || len(want.Buckets) != len(total.Buckets) {
		return fmt.Errorf("%s: the converted totals differ from the ones of summary.json", src)
	}
	for key, b := range want.Buckets {
		if got, ok := total.Buckets[key]; !ok || got.Count != b.Count {
			return fmt.Errorf("%s: the converted totals differ from the ones of summary.json: bucket %q", src, key)
		}
	}
	return nil
}
