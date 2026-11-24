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
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// labelV8 and nameV8 are how format 8 named outcomes and buckets.
func labelV8(r result) string {
	l := r.Reason
	if r.Reason == "ok_without_root" && r.WithRoot != "" {
		l = r.WithRoot + "+" + r.Reason
	}
	if len(r.Alt) > 0 {
		l += "+ok_with_other_chain"
	}
	return l
}

func nameV8(r *record) string {
	keys := make([]string, 0, len(r.Results))
	for k := range r.Results {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+"="+labelV8(r.Results[k]))
	}
	name := strings.Join(parts, " ")
	if len(r.Policy) > 0 {
		name += " policy=" + strings.Join(r.Policy, "+")
	}
	return name
}

func TestOutcomeFromV8(t *testing.T) {
	for _, tc := range []struct {
		key, label, want string
	}{
		{"lax509/tesseract_roots", "ok", "ok"},
		{"lax509/tesseract_roots", "not_same_path+ok_without_root", "fail_path_mismatch:ok_without_root"},
		{"lax509/tesseract_roots", "not_same_path+ok_with_other_chain", "fail_path_mismatch:fail_without_root+ok_with_other_chain"},
		{"lax509/tesseract_roots", "root_not_trusted+ok_with_other_chain", "fail_root_not_trusted:fail_without_root+ok_with_other_chain"},
		{"lax509/tesseract_roots", "root_not_trusted", "fail_root_not_trusted:fail_without_root+fail_with_other_chain"},
		{"unlax509/tesseract_roots", "chain_invalid", "fail_chain_invalid:fail_without_root+fail_with_other_chain"},
		{"unlax509/tesseract_roots", "chain_invalid+ok_with_other_chain", "fail_chain_invalid:fail_without_root+ok_with_other_chain"},
		{"unlax509/tesseract_roots", "sig_check_limit", "fail_sig_check_limit:fail_without_root+fail_with_other_chain"},
		{"unlax509/tesseract_roots", "unexpected", "fail_unexpected:fail_without_root+fail_with_other_chain"},
		{"unlax509/tesseract_roots", "root_unloadable", "fail_root_unloadable:fail_with_other_chain"},
		{"unlax509/tesseract_roots", "root_unloadable+ok_with_other_chain", "fail_root_unloadable:ok_with_other_chain"},
		{"unlax509/tesseract_roots", "parse_error", "fail_parse_error"},
		{"unlax509/tesseract_roots", "issuer_missing", "fail_issuer_missing"},
		{"unlax509/og_log_roots", "ok", "ok"},
		{"unlax509/og_log_roots", "not_same_path+ok_with_other_chain", "fail_path_mismatch:ok_with_other_chain"},
		{"unlax509/og_log_roots", "chain_invalid", "fail_chain_invalid:fail_with_other_chain"},
		{"unlax509/og_log_roots", "root_unloadable", "fail_root_unloadable:fail_with_other_chain"},
		{"unlax509/og_log_roots", "parse_error", "fail_parse_error"},
		{"ctgo/og_log_roots", "ok", "ok"},
		{"ctgo/og_log_roots", "not_same_path", "fail_path_mismatch"},
		{"ctgo/og_log_roots", "chain_invalid", "fail_chain_invalid"},
	} {
		got, err := outcomeFromV8(tc.key, tc.label)
		if err != nil || got != tc.want {
			t.Errorf("outcomeFromV8(%q, %q) = %q, %v, want %q", tc.key, tc.label, got, err, tc.want)
		}
	}
	if got, err := outcomeFromV8("lax509/tesseract_roots", "fail_path_mismatch"); err == nil {
		t.Errorf("outcomeFromV8 of a reason format 8 does not have = %q, want an error", got)
	}
}

// The name of a bucket is converted from text, and the name of a record is
// computed from its converted results: they have to agree, whatever the
// results, as long as the entry has issuers.
func TestBucketKeyFromV8AgreesWithRecords(t *testing.T) {
	var results []result
	for old := range reasonsV8 {
		switch old {
		case "ok":
			results = append(results, result{Reason: old})
		case "ok_without_root":
			for withRoot := range reasonsV8 {
				if withRoot != "ok" && withRoot != "ok_without_root" {
					results = append(results, result{Reason: old, WithRoot: withRoot, Err: "boom"})
				}
			}
		default:
			results = append(results,
				result{Reason: old, Err: "boom"},
				result{Reason: old, Alt: []string{"leaf", "root"}},
				result{Reason: old, AltErr: "sig_check_limit"})
		}
	}
	keys := []string{"ctgo/argon_roots", "lax509/argon_roots", "lax509/tesseract_roots", "unlax509/argon_roots", "unlax509/tesseract_roots"}
	n := 0
	for i, a := range results {
		// Every result under every key, next to varying other results.
		for k, key := range keys {
			r := &record{Index: int64(n), Chain: []string{"intermediate", "root"}, Results: map[string]result{}}
			for j, other := range keys {
				r.Results[other] = results[(i+j*7+k)%len(results)]
			}
			r.Results[key] = a
			if n%5 == 0 {
				r.Policy = []string{policyNoServerAuth, policyNotAfterTooLate}
			}
			n++

			want, err := bucketKeyFromV8(nameV8(r))
			if err != nil {
				t.Fatalf("bucketKeyFromV8(%q): %v", nameV8(r), err)
			}
			if err := recordFromV8(r); err != nil {
				t.Fatal(err)
			}
			if got := r.name(); got != want {
				t.Errorf("record converts to %q, its bucket to %q", got, want)
			}
			for old := range reasonsV8 {
				if old != "ok" && old != "ok_without_root" && strings.Contains(strings.ReplaceAll(want, "fail_"+old, ""), old) {
					t.Errorf("%q still holds the format 8 reason %q", want, old)
				}
			}
			if strings.Contains(want, "argon") || strings.Contains(want, "not_same_path") {
				t.Errorf("%q still holds a format 8 name", want)
			}
		}
	}
}

func TestErrFromV8(t *testing.T) {
	for old, want := range map[string]string{
		"x509: certificate signed by unknown authority": "x509: certificate signed by unknown authority",
		"issuer 1: x509: malformed":                     "issuer 1: x509: malformed",
		"":                                              "",
		"not_same_path":                                 "fail_path_mismatch",
		"chain_invalid: x509: certificate has expired": "fail_chain_invalid: x509: certificate has expired",
		"ok: fine": "ok: fine",
		"lax509/argon_roots: x509: unknown authority (nested: x)": "lax509/argon_roots: x509: unknown authority (nested: x)",
	} {
		if got := errFromV8(old); got != want {
			t.Errorf("errFromV8(%q) = %q, want %q", old, got, want)
		}
	}
	if got, want := errorKeyFromV8("unlax509/argon_roots: x509: boom: again"), "unlax509/og_log_roots: x509: boom: again"; got != want {
		t.Errorf("errorKeyFromV8 = %q, want %q", got, want)
	}
}

// Files as format 8 wrote them.
const (
	runV8 = `{
  "archive": "https://example.com/log",
  "argon-roots": "https://example.com/get-roots",
  "ctgo": "true",
  "go": "go1.26.10",
  "summary-format": "8",
  "tesseract-roots": "https://example.org/get-roots"
}
`
	recordsV8 = `{"i":7,"leaf":"aa","chain":["i1","r1"],"results":{"ctgo/argon_roots":{"r":"ok"},"lax509/argon_roots":{"r":"ok"},"lax509/tesseract_roots":{"r":"ok"},"unlax509/argon_roots":{"r":"chain_invalid","err":"x509: insecure algorithm"},"unlax509/tesseract_roots":{"r":"chain_invalid","err":"x509: insecure algorithm"}},"root":{"sha256":"r1","subject":"CN=Root","self_signed":true,"in_argon_get_roots":true,"in_tesseract":true}}
{"i":9,"precert":true,"leaf":"bb","chain":["i1","r1"],"results":{"ctgo/argon_roots":{"r":"ok"},"lax509/argon_roots":{"r":"ok"},"lax509/tesseract_roots":{"r":"ok_without_root","with_root":"not_same_path","anchor":"r2"},"unlax509/argon_roots":{"r":"not_same_path","alt":["bb","i1","r2"]},"unlax509/tesseract_roots":{"r":"not_same_path","alt":["bb","i1","r2"],"alt_err":"sig_check_limit"}},"root":{"sha256":"r1","self_signed":true,"in_argon_get_roots":false,"in_tesseract":false,"same_subject_key_in_tesseract":true}}
`
	okV8      = "ctgo/argon_roots=ok lax509/argon_roots=ok lax509/tesseract_roots=ok unlax509/argon_roots=ok unlax509/tesseract_roots=ok"
	noRootV8  = "ctgo/argon_roots=ok lax509/argon_roots=ok lax509/tesseract_roots=not_same_path+ok_without_root unlax509/argon_roots=ok unlax509/tesseract_roots=not_same_path+ok_without_root"
	invalidV8 = "ctgo/argon_roots=ok lax509/argon_roots=ok lax509/tesseract_roots=ok unlax509/argon_roots=chain_invalid unlax509/tesseract_roots=chain_invalid"
	crossV8   = "ctgo/argon_roots=ok lax509/argon_roots=ok lax509/tesseract_roots=not_same_path+ok_without_root unlax509/argon_roots=not_same_path+ok_with_other_chain unlax509/tesseract_roots=not_same_path+ok_with_other_chain"

	okV9      = "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok unlax509/og_log_roots=ok unlax509/tesseract_roots=ok"
	noRootV9  = "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=fail_path_mismatch:ok_without_root unlax509/og_log_roots=ok unlax509/tesseract_roots=fail_path_mismatch:ok_without_root"
	invalidV9 = "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok unlax509/og_log_roots=fail_chain_invalid:fail_with_other_chain unlax509/tesseract_roots=fail_chain_invalid:fail_without_root+fail_with_other_chain"
	crossV9   = "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=fail_path_mismatch:ok_without_root unlax509/og_log_roots=fail_path_mismatch:ok_with_other_chain unlax509/tesseract_roots=fail_path_mismatch:fail_without_root+ok_with_other_chain"
)

// summaryV8 is the summary of a zip holding the two entries of recordsV8, and
// eight entries that are only counted.
func summaryV8(t *testing.T) []byte {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(recordsV8), "\n")
	chain := func(record string) []map[string]any {
		return []map[string]any{{
			"count":         1,
			"intermediates": []map[string]string{{"sha256": "i1", "crtsh": "https://crt.sh/?sha256=i1"}},
			"root":          map[string]string{"sha256": "r1", "crtsh": "https://crt.sh/?sha256=r1"},
			"example":       json.RawMessage(record),
			"example_crtsh": "https://crt.sh/?sha256=x",
		}}
	}
	var settings map[string]string
	if err := json.Unmarshal([]byte(runV8), &settings); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(map[string]any{
		"zips":       []string{"000.zip"},
		"go_version": "go1.26.10",
		"config":     settings,
		"entries":    10,
		"diagnosed":  10,
		"skipped":    0,
		"all_ok":     5,
		"buckets": map[string]any{
			okV8:     map[string]any{"count": 5},
			noRootV8: map[string]any{"count": 3},
			invalidV8: map[string]any{
				"count":           1,
				"errors":          map[string]int{"unlax509/argon_roots: x509: insecure algorithm": 1, "unlax509/tesseract_roots: x509: insecure algorithm": 1},
				"distinct_chains": 1,
				"chains":          chain(lines[0]),
			},
			crossV8: map[string]any{"count": 1, "distinct_chains": 1, "chains": chain(lines[1])},
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeDirV8(t *testing.T, dir string, summary []byte) {
	t.Helper()
	var records bytes.Buffer
	gz := gzip.NewWriter(&records)
	if _, err := gz.Write([]byte(recordsV8)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"run.json":             []byte(runV8),
		"roots-argon.json":     []byte(`{"certificates":["argon"]}`),
		"roots-tesseract.json": []byte(`{"certificates":["tesseract"]}`),
		"000.summary.json":     summary,
		"000.jsonl.gz":         records.Bytes(),
		"summary.json":         summary,
		"summary.txt":          []byte("zips: 1 ... argon_roots\n"),
		"run.log":              []byte("000.zip: argon_roots: 672\n"),
		"flags.txt":            []byte("-archive https://example.com/log -argon-roots https://example.com/get-roots -readahead 8 -shortcut\n"),
		"002.jsonl.gz.tmp":     []byte("left over"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readRecordsText(t *testing.T, path string) (records []*record, text string) {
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
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		records = append(records, &r)
	}
	return records, string(data)
}

func TestConvertV8(t *testing.T) {
	src, dst := filepath.Join(t.TempDir(), "old"), filepath.Join(t.TempDir(), "new")
	writeDirV8(t, src, summaryV8(t))
	writeDirV8(t, filepath.Join(src, "p1"), summaryV8(t))
	if err := os.MkdirAll(filepath.Join(src, "backup"), 0o755); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(src, "000.summary.json"))
	if err != nil {
		t.Fatal(err)
	}

	if err := convertV8(src, dst); err != nil {
		t.Fatalf("convertV8: %v", err)
	}

	for _, dir := range []string{dst, filepath.Join(dst, "p1")} {
		// Settings.
		var settings map[string]string
		data, err := os.ReadFile(filepath.Join(dir, "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &settings); err != nil {
			t.Fatal(err)
		}
		if settings["summary-format"] != summaryFormat || settings["og-log-roots"] != "https://example.com/get-roots" || settings["tesseract-roots"] != "https://example.org/get-roots" || len(settings) != 6 {
			t.Errorf("%s: run.json = %v", dir, settings)
		}
		if _, ok := settings["argon-roots"]; ok {
			t.Errorf("%s: run.json still has argon-roots", dir)
		}

		// Summaries: the one of the zip, and the totals added up again.
		for _, name := range []string{"000.summary.json", "summary.json"} {
			s, err := readSummary(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if s.Entries != 10 || s.Diagnosed != 10 || s.AllOK != 5 || len(s.Zips) != 1 || s.GoVersion != "go1.26.10" || s.Config["summary-format"] != summaryFormat || s.Config["og-log-roots"] == "" {
				t.Errorf("%s: %s = %+v", dir, name, s)
			}
			if len(s.Buckets) != 4 {
				t.Fatalf("%s: %s has %d buckets, want 4", dir, name, len(s.Buckets))
			}
			for key, count := range map[string]int64{okV9: 5, noRootV9: 3, invalidV9: 1, crossV9: 1} {
				if b := s.Buckets[key]; b == nil || b.Count != count {
					t.Errorf("%s: %s: bucket %q = %+v, want %d entries", dir, name, key, b, count)
				}
			}
			if b := s.Buckets[noRootV9]; b != nil && (len(b.Chains) != 0 || len(b.Errors) != 0) {
				t.Errorf("%s: %s: the counted bucket has %d chains and %d errors, want none", dir, name, len(b.Chains), len(b.Errors))
			}
			b := s.Buckets[invalidV9]
			if b == nil || len(b.Chains) != 1 || len(b.Errors) != 2 || b.Errors["unlax509/og_log_roots: x509: insecure algorithm"] != 1 || b.Errors["unlax509/tesseract_roots: x509: insecure algorithm"] != 1 {
				t.Fatalf("%s: %s: bucket %q = %+v", dir, name, invalidV9, b)
			}
			ex := b.Chains[0].Example
			if ex.Index != 7 || ex.Results["unlax509/og_log_roots"].Reason != reasonChainInvalid || ex.Root == nil || !ex.Root.InOGLogGetRoots || !ex.Root.InTesseract || ex.name() != invalidV9 {
				t.Errorf("%s: %s: example = %+v, root %+v", dir, name, ex, ex.Root)
			}
		}
		text, err := os.ReadFile(filepath.Join(dir, "summary.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), crossV9) || strings.Contains(string(text), "argon") {
			t.Errorf("%s: summary.txt = %s", dir, text)
		}

		// Records.
		records, raw := readRecordsText(t, filepath.Join(dir, "000.jsonl.gz"))
		if len(records) != 2 || records[0].Index != 7 || records[1].Index != 9 {
			t.Fatalf("%s: records = %s", dir, raw)
		}
		for _, old := range []string{"argon", "not_same_path", `"chain_invalid"`, `"sig_check_limit"`} {
			if strings.Contains(raw, old) {
				t.Errorf("%s: records still hold %s: %s", dir, old, raw)
			}
		}
		r := records[1]
		got := r.Results["unlax509/tesseract_roots"]
		if got.Reason != reasonPathMismatch || got.AltErr != reasonSigCheckLimit || len(got.Alt) != 3 {
			t.Errorf("%s: unlax509/tesseract_roots = %+v", dir, got)
		}
		if got := r.Results["lax509/tesseract_roots"]; got.Reason != reasonOKWithoutRoot || got.WithRoot != reasonPathMismatch || got.Anchor != "r2" {
			t.Errorf("%s: lax509/tesseract_roots = %+v", dir, got)
		}
		if !r.Precert || r.Root == nil || r.Root.InOGLogGetRoots || !r.Root.SameSubjectKeyInTesseract || r.name() != crossV9 {
			t.Errorf("%s: record = %+v, root %+v, name %q", dir, r, r.Root, r.name())
		}

		// Other files.
		for name, want := range map[string]string{
			"roots-og-log.json":    `{"certificates":["argon"]}`,
			"roots-tesseract.json": `{"certificates":["tesseract"]}`,
			"run.log":              "000.zip: argon_roots: 672\n",
			"flags.txt":            "-archive https://example.com/log -og-log-roots https://example.com/get-roots -readahead 8 -shortcut\n",
		} {
			if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
				t.Errorf("%s: %s = %q, %v, want %q", dir, name, got, err, want)
			}
		}
		for _, name := range []string{"roots-argon.json", "002.jsonl.gz.tmp", "backup"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				t.Errorf("%s: %s was converted, want it left out", dir, name)
			}
		}
	}

	// The source is only read.
	if after, err := os.ReadFile(filepath.Join(src, "000.summary.json")); err != nil || !bytes.Equal(before, after) {
		t.Errorf("convertV8 changed its source: %v", err)
	}
	// Converted output is not format 8, and cannot be converted again.
	if err := convertV8(dst, filepath.Join(t.TempDir(), "again")); err == nil || !strings.Contains(err.Error(), "summary-format") {
		t.Errorf("convertV8 of converted output = %v, want a summary-format error", err)
	}
	// Nor into a directory that holds something.
	if err := convertV8(src, dst); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("convertV8 into a directory in use = %v, want an error", err)
	}
}

// A bucket is converted assuming that its entries have issuers. An entry
// without any, when there is a record to tell, stops the conversion rather
// than be given the wrong name.
func TestConvertV8RefusesEntryWithoutIssuers(t *testing.T) {
	notTrustedV8 := "ctgo/argon_roots=ok lax509/argon_roots=ok lax509/tesseract_roots=root_not_trusted unlax509/argon_roots=ok unlax509/tesseract_roots=chain_invalid"
	rec := `{"i":3,"leaf":"aa","chain":[],"results":{"ctgo/argon_roots":{"r":"ok"},"lax509/argon_roots":{"r":"ok"},"lax509/tesseract_roots":{"r":"root_not_trusted"},"unlax509/argon_roots":{"r":"ok"},"unlax509/tesseract_roots":{"r":"chain_invalid"}}}`
	summary := strings.Replace(string(summaryV8(t)), invalidV8, notTrustedV8, 1)
	first := strings.Split(strings.TrimSpace(recordsV8), "\n")[0]
	var compact bytes.Buffer
	if err := json.Indent(&compact, []byte(first), "          ", "  "); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, compact.String()) {
		t.Fatal("the example record is not where the test expects it")
	}
	summary = strings.Replace(summary, compact.String(), rec, 1)

	src := filepath.Join(t.TempDir(), "old")
	writeDirV8(t, src, []byte(summary))
	err := convertV8(src, filepath.Join(t.TempDir(), "new"))
	if err == nil || !strings.Contains(err.Error(), "entry 3") {
		t.Errorf("convertV8 = %v, want an error about entry 3", err)
	}
}

func TestConvertV8Errors(t *testing.T) {
	for _, tc := range []struct {
		desc    string
		edit    func(dir string) error
		wantErr string
	}{
		{
			desc:    "not an output directory",
			edit:    func(dir string) error { return os.Remove(filepath.Join(dir, "run.json")) },
			wantErr: "not an output directory",
		},
		{
			desc: "another format",
			edit: func(dir string) error {
				return os.WriteFile(filepath.Join(dir, "run.json"), []byte(strings.Replace(runV8, `"8"`, `"7"`, 1)), 0o644)
			},
			wantErr: "summary-format",
		},
		{
			desc: "unknown reason",
			edit: func(dir string) error {
				return os.WriteFile(filepath.Join(dir, "000.summary.json"), []byte(strings.ReplaceAll(string(summaryV8(t)), "chain_invalid", "something_else")), 0o644)
			},
			wantErr: "something_else",
		},
		{
			desc: "totals that do not add up",
			edit: func(dir string) error {
				return os.WriteFile(filepath.Join(dir, "summary.json"), []byte(strings.Replace(string(summaryV8(t)), `"count": 5`, `"count": 6`, 1)), 0o644)
			},
			wantErr: "differ",
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			src := filepath.Join(t.TempDir(), "old")
			writeDirV8(t, src, summaryV8(t))
			if err := tc.edit(src); err != nil {
				t.Fatal(err)
			}
			err := convertV8(src, filepath.Join(t.TempDir(), "new"))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("convertV8 = %v, want an error holding %q", err, tc.wantErr)
			}
		})
	}
}
