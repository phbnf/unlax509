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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSunlightValidator(t *testing.T) {
	trusted := newRoot(t, "Trusted Root")
	// Another certificate for the same root: same name, same key.
	reissued := issue(t, nil, trusted.key, caTemplate("Trusted Root"))
	// One that an intermediate cannot be: it is not a CA certificate.
	notCA := issue(t, nil, trusted.key, &x509.Certificate{Subject: trusted.x.Subject})
	untrusted := newRoot(t, "Untrusted Root")
	ca := newCA(t, trusted, "Issuing CA")
	untrustedCA := newCA(t, untrusted, "Untrusted Issuing CA")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := issue(t, trusted, rsaKey, caTemplate("RSA CA"))
	preIssuer := newCA(t, ca, "Precertificate Signing Certificate", func(c *x509.Certificate) {
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}}
	})
	poisoned := func(c *x509.Certificate) { c.ExtraExtensions = append(c.ExtraExtensions, ctPoison) }
	lastYear := time.Now().AddDate(-1, 0, 0)

	for _, tc := range []struct {
		name string
		// tesseract are the TesseraCT roots: the trusted root by default.
		tesseract [][]byte
		leaf      []byte
		precert   bool
		chain     [][]byte
		// others are issuers of the archive that are not in the chain.
		others [][]byte
		// notAfterLimit, if set, is the end of the interval of the log.
		notAfterLimit *time.Time
		// The outcomes, and the anchors if they are not the last
		// certificate of the chain.
		wantOGLog, wantTesseract             string
		wantOGLogAnchor, wantTesseractAnchor []byte
		// wantLax is the outcome of lax509 with the TesseraCT roots, where
		// it tells what sunlight does differently.
		wantLax string
	}{
		{
			name:          "accepted",
			leaf:          newLeaf(t, ca),
			chain:         ders(ca, trusted),
			wantOGLog:     reasonOK,
			wantTesseract: reasonOK,
		},
		{
			name:          "precertificate",
			leaf:          newLeaf(t, ca, poisoned),
			precert:       true,
			chain:         ders(ca, trusted),
			wantOGLog:     reasonOK,
			wantTesseract: reasonOK,
		},
		{
			name:                "recorded without its root",
			leaf:                newLeaf(t, ca),
			chain:               ders(ca),
			others:              ders(trusted),
			wantOGLog:           reasonOK,
			wantTesseract:       reasonOK,
			wantOGLogAnchor:     trusted.der,
			wantTesseractAnchor: trusted.der,
		},
		{
			name:          "root that TesseraCT does not trust",
			leaf:          newLeaf(t, untrustedCA),
			chain:         ders(untrustedCA, untrusted),
			wantOGLog:     reasonOK,
			wantTesseract: "fail_unknown_root:fail_without_root",
		},
		{
			// crypto/x509 does not verify SHA-1 signatures. This verifier
			// does, as lax509 does.
			name:          "SHA-1 signature",
			leaf:          newLeaf(t, rsaCA, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA }),
			chain:         ders(rsaCA, trusted),
			wantOGLog:     reasonOK,
			wantTesseract: reasonOK,
			wantLax:       reasonOK,
		},
		{
			// The recorded root is verified as an intermediate, signed by
			// the trusted certificate of the root. TesseraCT only accepts
			// such a chain without its last certificate.
			name:                "another certificate of a trusted root",
			tesseract:           ders(reissued),
			leaf:                newLeaf(t, ca),
			chain:               ders(ca, trusted),
			wantOGLog:           reasonOK,
			wantTesseract:       reasonOK,
			wantTesseractAnchor: reissued.der,
			wantLax:             "fail_path_mismatch:ok_without_root",
		},
		{
			// The recorded root does not pass the checks of an
			// intermediate. Without it, the trusted certificate of the
			// root is found.
			name:                "another certificate of a trusted root, that cannot be an intermediate",
			leaf:                newLeaf(t, ca),
			chain:               ders(ca, notCA),
			wantOGLog:           reasonOK,
			wantTesseract:       "fail_not_ca:ok_without_root",
			wantTesseractAnchor: trusted.der,
		},
		{
			name:          "Precertificate Signing Certificate",
			leaf:          newLeaf(t, preIssuer, poisoned),
			precert:       true,
			chain:         ders(preIssuer, ca, trusted),
			wantOGLog:     "fail_preissuer",
			wantTesseract: "fail_preissuer:fail_without_root",
			wantLax:       reasonOK,
		},
		{
			name:          "leaf without the ServerAuth EKU",
			leaf:          newLeaf(t, ca, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }),
			chain:         ders(ca, trusted),
			wantOGLog:     "fail_eku",
			wantTesseract: "fail_eku:fail_without_root",
		},
		{
			name:          "NotAfter after the interval of the log",
			leaf:          newLeaf(t, ca),
			chain:         ders(ca, trusted),
			notAfterLimit: &lastYear,
			wantOGLog:     "fail_not_after_range",
			wantTesseract: "fail_not_after_range:fail_without_root",
		},
		{
			name:          "certificate recorded as a precertificate",
			leaf:          newLeaf(t, ca),
			precert:       true,
			chain:         ders(ca, trusted),
			wantOGLog:     "fail_endpoint_mismatch",
			wantTesseract: "fail_endpoint_mismatch:fail_without_root",
		},
		{
			name:          "precertificate recorded as a certificate",
			leaf:          newLeaf(t, ca, poisoned),
			chain:         ders(ca, trusted),
			wantOGLog:     "fail_endpoint_mismatch",
			wantTesseract: "fail_endpoint_mismatch:fail_without_root",
		},
		{
			name:          "signed by another CA",
			leaf:          newLeaf(t, ca),
			chain:         ders(untrustedCA, untrusted),
			wantOGLog:     "fail_name_mismatch",
			wantTesseract: "fail_name_mismatch:fail_without_root",
		},
		{
			// No issuer: there is no last certificate to leave out.
			name:          "root on its own",
			leaf:          trusted.der,
			wantOGLog:     "fail_eku",
			wantTesseract: "fail_eku",
		},
	} {
		// With the shortcut and without: the results have to be the same.
		for _, shortcut := range []bool{false, true} {
			name := tc.name
			if shortcut {
				name += ", with the shortcut"
			}
			t.Run(name, func(t *testing.T) {
				tesseract := tc.tesseract
				if tesseract == nil {
					tesseract = ders(trusted)
				}
				a := newTestAnalyzer(tesseract, shortcut)
				a.useSunlight, a.tesseractListed, a.notAfterLimit = true, tesseract, tc.notAfterLimit

				r := diagnoseChain(a, tc.leaf, tc.precert, tc.chain, tc.others...)

				for _, want := range []struct {
					key     string
					outcome string
					anchor  []byte
				}{
					{key: keySunlightOGLog, outcome: tc.wantOGLog, anchor: tc.wantOGLogAnchor},
					{key: keySunlightTesseract, outcome: tc.wantTesseract, anchor: tc.wantTesseractAnchor},
				} {
					got, ok := r.Results[want.key]
					wantAnchor := ""
					if want.anchor != nil {
						wantAnchor = fpOf(want.anchor)
					}
					if !ok || r.outcome(want.key) != want.outcome || got.Anchor != wantAnchor {
						t.Errorf("%s = %+v, outcome %q, want the outcome %q and the anchor %q", want.key, got, r.outcome(want.key), want.outcome, wantAnchor)
					}
					// The error is the one of the chain as recorded.
					if (got.Err != "") != (want.outcome != reasonOK) {
						t.Errorf("%s has the error %q, want one only if the chain is rejected as recorded", want.key, got.Err)
					}
				}
				if got := r.outcome("lax509/tesseract_roots"); tc.wantLax != "" && got != tc.wantLax {
					t.Errorf("outcome of lax509/tesseract_roots = %q, want %q", got, tc.wantLax)
				}
			})
		}
	}
}

func TestSunlightMissingIssuer(t *testing.T) {
	root := newRoot(t, "Root")
	a := newTestAnalyzer(ders(root), false)
	a.useSunlight, a.tesseractListed = true, ders(root)
	leaf := newLeaf(t, root)
	e := &entry{leaf: leaf, chain: [][sha256.Size]byte{sha256.Sum256(root.der)}}

	archive := newIssuerSet(nil, a.engines)
	a.setOGLogRoots(archive)
	r := a.diagnose(e, parseLeaf(leaf), archive)

	for _, key := range []string{keySunlightOGLog, keySunlightTesseract} {
		if got := r.outcome(key); got != reasonIssuerMissing {
			t.Errorf("outcome of %s = %q, want %q", key, got, reasonIssuerMissing)
		}
	}
}

func TestSunlightBlocksKeys(t *testing.T) {
	root := newRoot(t, "Root")
	ca := newCA(t, root, "Issuing CA")
	leaf := newLeaf(t, ca)
	v := newSunlightValidator(ders(root), ders(root), nil, nil, false)
	// Block the key of the CA, in place of one of the default keys.
	v.ogLog.BlockedKeys = [][sha256.Size]byte{sha256.Sum256(ca.x.RawSubjectPublicKeyInfo)}

	ogLog, tesseract := v.validate([][]byte{leaf, ca.der, root.der}, false)

	if ogLog.Reason != "fail_blocked_key" || tesseract.Reason != reasonOK {
		t.Errorf("validate() = %q, %q, want fail_blocked_key where the key is blocked, and ok", ogLog.Reason, tesseract.Reason)
	}
	if got := len(v.tesseract.BlockedKeys); got != len(sunlightBlockedKeys) {
		t.Errorf("%d keys blocked by default, want %d", got, len(sunlightBlockedKeys))
	}
}

// TestSunlightDetail checks which entries get a record because of sunlight.
func TestSunlightDetail(t *testing.T) {
	ok := result{Reason: reasonOK}
	withoutRoot := result{Reason: reasonOKWithoutRoot, WithRoot: reasonPathMismatch}
	rejected := result{Reason: "fail_preissuer"}
	results := func(lax, unlax, sunlightOGLog, sunlightTesseract result) map[string]result {
		return map[string]result{
			"ctgo/og_log_roots":        ok,
			"lax509/og_log_roots":      ok,
			"lax509/tesseract_roots":   lax,
			"unlax509/og_log_roots":    ok,
			"unlax509/tesseract_roots": unlax,
			keySunlightOGLog:           sunlightOGLog,
			keySunlightTesseract:       sunlightTesseract,
		}
	}
	for _, tc := range []struct {
		name string
		r    *record
		want bool
	}{
		{name: "accepted everywhere", r: &record{Results: results(ok, ok, ok, ok)}},
		{name: "sunlight rejects what the source log accepted", r: &record{Results: results(ok, ok, rejected, rejected)}, want: true},
		{name: "sunlight rejects with the TesseraCT roots what lax509 accepts", r: &record{Results: results(ok, ok, ok, rejected)}, want: true},
		// Only counted: chains that end with another certificate of a
		// trusted root are common.
		{name: "sunlight accepts with the TesseraCT roots what lax509 rejects", r: &record{Chain: []string{"root"}, Results: results(withoutRoot, withoutRoot, ok, ok)}},
		{name: "sunlight and lax509 both reject with the TesseraCT roots", r: &record{Results: results(result{Reason: reasonRootNotTrusted}, result{Reason: reasonRootNotTrusted}, ok, result{Reason: "fail_unknown_root"})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.detailed(false); got != tc.want {
				t.Errorf("detailed(false) = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRunWithSunlight runs the validator end to end, from an archive and from
// a live log.
func TestRunWithSunlight(t *testing.T) {
	root := newRoot(t, "Root")
	ca := newCA(t, root, "Issuing CA")
	preIssuer := newCA(t, ca, "Precertificate Signing Certificate", func(c *x509.Certificate) {
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}}
	})
	entries := []testEntry{
		{leaf: newLeaf(t, ca), chain: ders(ca, root)},
		{
			leaf: newLeaf(t, preIssuer, func(c *x509.Certificate) {
				c.ExtraExtensions = append(c.ExtraExtensions, ctPoison)
			}),
			precert: true,
			chain:   ders(preIssuer, ca, root),
		},
	}
	archive := t.TempDir()
	writeArchiveZip(t, archive, "000.zip", []*testCert{root, ca, preIssuer}, map[string][]byte{
		"tile/data/000.p/2": buildTile(entries),
	})
	_, staticURL, rfcURL, logList := newFakeLog(t, entries, root.der)

	accepted := "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok sunlight/og_log_roots=ok sunlight/tesseract_roots=ok unlax509/og_log_roots=ok unlax509/tesseract_roots=ok"
	preIssued := "ctgo/og_log_roots=ok lax509/og_log_roots=ok lax509/tesseract_roots=ok sunlight/og_log_roots=fail_preissuer sunlight/tesseract_roots=fail_preissuer:fail_without_root unlax509/og_log_roots=ok unlax509/tesseract_roots=ok"
	for _, tc := range []struct {
		name string
		cfg  func() *config
	}{
		{name: "archive", cfg: func() *config {
			cfg := liveConfig(t, "", "", root.der)
			cfg.archive, cfg.ogLogRoots = archive, rfcURL+"ct/v1/get-roots"
			return cfg
		}},
		{name: "static log", cfg: func() *config { return liveConfig(t, staticURL, logList, root.der) }},
		{name: "RFC 6962 log", cfg: func() *config { return liveConfig(t, rfcURL, logList, root.der) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg()
			cfg.sunlight, cfg.detail = true, detailDisagreements

			if err := run(context.Background(), cfg); err != nil {
				t.Fatalf("run() err = %v", err)
			}

			total, err := readSummary(filepath.Join(cfg.out, "summary.json"))
			if err != nil {
				t.Fatal(err)
			}
			if len(total.Buckets) != 2 || total.Buckets[accepted] == nil || total.Buckets[accepted].Count != 1 || total.Buckets[preIssued] == nil || total.Buckets[preIssued].Count != 1 {
				names := []string{}
				for name := range total.Buckets {
					names = append(names, name)
				}
				t.Errorf("buckets = %q, want one entry in each of %q and %q", names, accepted, preIssued)
			}
			// The entry sunlight rejects has a record, with the error.
			records := readRecords(t, filepath.Join(cfg.out, "000.jsonl.gz"))
			if len(records) != 1 || records[0].Index != 1 || !strings.Contains(records[0].Results[keySunlightOGLog].Err, "Precertificate Signing Certificates are not supported") {
				t.Errorf("records = %+v, want the precertificate, with the error of sunlight", records)
			}

			settings, err := os.ReadFile(filepath.Join(cfg.out, "run.json"))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]string
			if err := json.Unmarshal(settings, &got); err != nil {
				t.Fatal(err)
			}
			if got["sunlight"] != "true" {
				t.Errorf("run.json = %v, want sunlight to be true", got)
			}
			// Results with and without sunlight do not mix.
			without := *cfg
			without.sunlight = false
			if err := run(context.Background(), &without); err == nil || !strings.Contains(err.Error(), "other settings") {
				t.Errorf("run() without sunlight in the same directory err = %v, want a settings mismatch", err)
			}
		})
	}

	// The settings of a run without sunlight are the ones of the runs made
	// before there was such a validator.
	cfg := liveConfig(t, "", "", root.der)
	cfg.archive, cfg.ogLogRoots = archive, rfcURL+"ct/v1/get-roots"
	if _, ok := cfg.settings()["sunlight"]; ok {
		t.Error("the settings of a run without sunlight mention it")
	}
}
