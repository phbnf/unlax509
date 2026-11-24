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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testCert is a certificate made for a test, with the key to issue more.
type testCert struct {
	der []byte
	key crypto.Signer
	x   *x509.Certificate
}

var testSerial atomic.Int64

func newKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issue signs tmpl with parent, or with key itself if parent is nil.
// Unset serial numbers and validity periods get defaults.
func issue(t *testing.T, parent *testCert, key crypto.Signer, tmpl *x509.Certificate) *testCert {
	t.Helper()
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(testSerial.Add(1))
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	}
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.x, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", tmpl.Subject.CommonName, err)
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(%s): %v", tmpl.Subject.CommonName, err)
	}
	return &testCert{der: der, key: key, x: x}
}

type certOption func(*x509.Certificate)

func caTemplate(cn string, opts ...certOption) *x509.Certificate {
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	for _, o := range opts {
		o(tmpl)
	}
	return tmpl
}

func newRoot(t *testing.T, cn string, opts ...certOption) *testCert {
	t.Helper()
	return issue(t, nil, newKey(t), caTemplate(cn, opts...))
}

func newCA(t *testing.T, parent *testCert, cn string, opts ...certOption) *testCert {
	t.Helper()
	return issue(t, parent, newKey(t), caTemplate(cn, opts...))
}

func newLeaf(t *testing.T, parent *testCert, opts ...certOption) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf.example"},
		DNSNames:    []string{"leaf.example"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, o := range opts {
		o(tmpl)
	}
	return issue(t, parent, newKey(t), tmpl).der
}

var ctPoison = pkix.Extension{Id: oidExtensionCTPoison, Critical: true, Value: asn1.NullBytes}

func fpOf(der []byte) string {
	fp := sha256.Sum256(der)
	return hex.EncodeToString(fp[:])
}

func ders(certs ...*testCert) [][]byte {
	out := make([][]byte, 0, len(certs))
	for _, c := range certs {
		out = append(out, c.der)
	}
	return out
}

func newTestAnalyzer(tesseractRoots [][]byte, shortcut bool) *analyzer {
	engines := []engine{laxEngine{}, unlaxEngine{}}
	return &analyzer{
		engines:           engines,
		tesseract:         newRootSet(setTesseract, tesseractRoots, engines),
		useCTGo:           true,
		shortcut:          shortcut,
		requireServerAuth: true,
	}
}

// diagnoseChain diagnoses an entry whose recorded chain is chain, in an
// archive that also holds the others issuers. The source log lists no root:
// the og_log_roots set is made of the self-signed issuers of the archive.
func diagnoseChain(a *analyzer, leaf []byte, precert bool, chain [][]byte, others ...[]byte) *record {
	e := &entry{index: 42, precert: precert, leaf: leaf}
	var issuers []*cert
	for _, der := range chain {
		e.chain = append(e.chain, sha256.Sum256(der))
		issuers = append(issuers, parseIssuer(der))
	}
	for _, der := range others {
		issuers = append(issuers, parseIssuer(der))
	}
	archive := newIssuerSet(issuers, a.engines)
	a.setOGLogRoots(archive)
	return a.diagnose(e, parseLeaf(leaf), archive)
}

func reasonsOf(r *record) map[string]string {
	out := map[string]string{}
	for k, v := range r.Results {
		out[k] = v.Reason
	}
	return out
}

func allReasons(ctgo, laxOGLog, laxTesseract, unlaxOGLog, unlaxTesseract string) map[string]string {
	return map[string]string{
		"ctgo/og_log_roots":        ctgo,
		"lax509/og_log_roots":      laxOGLog,
		"lax509/tesseract_roots":   laxTesseract,
		"unlax509/og_log_roots":    unlaxOGLog,
		"unlax509/tesseract_roots": unlaxTesseract,
	}
}

func TestDiagnose(t *testing.T) {
	trusted := newRoot(t, "Trusted Root")
	untrusted := newRoot(t, "Untrusted Root")
	loneRoot := newRoot(t, "Root Logged On Its Own")
	lonelyLeaf := newLeaf(t, trusted)
	ca := newCA(t, trusted, "Issuing CA")
	untrustedCA := newCA(t, untrusted, "Untrusted Issuing CA")
	unrelatedCA := newCA(t, trusted, "Unrelated CA")

	// The same root, issued twice: only the second one is trusted.
	rootKey := newKey(t)
	oldRoot := issue(t, nil, rootKey, caTemplate("Reissued Root"))
	reissuedRoot := issue(t, nil, rootKey, caTemplate("Reissued Root"))
	oldRootCA := newCA(t, oldRoot, "CA Under Reissued Root")

	// The same CA, certified by an untrusted and by a trusted root.
	crossKey := newKey(t)
	crossUntrusted := issue(t, untrusted, crossKey, caTemplate("Cross-signed CA"))
	crossTrusted := issue(t, trusted, crossKey, caTemplate("Cross-signed CA"))

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := issue(t, trusted, rsaKey, caTemplate("RSA CA"))

	constrainedCA := newCA(t, trusted, "Name Constrained CA", func(c *x509.Certificate) {
		c.PermittedDNSDomainsCritical = true
		c.PermittedDNSDomains = []string{"allowed.example"}
	})
	pathLenCA := newCA(t, trusted, "Path Length 0 CA", func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 0, true
	})
	belowPathLenCA := newCA(t, pathLenCA, "CA Below Path Length 0 CA")
	preIssuer := newCA(t, ca, "Precertificate Signing Certificate", func(c *x509.Certificate) {
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}}
	})
	// A CA certificate that TesseraCT also trusts as a root.
	trustedCrossCert := newCA(t, trusted, "Cross-certificate Trusted As A Root")
	expiredCA := newCA(t, trusted, "Expired CA", func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
	})

	// Signed by a key that is not the one of the issuer it names.
	wrongKey := newKey(t)
	impostor := *ca.x
	impostor.PublicKey = wrongKey.Public()
	forged := issue(t, &testCert{x: &impostor, key: wrongKey}, newKey(t), &x509.Certificate{
		Subject:     pkix.Name{CommonName: "forged.example"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}).der
	garbage := []byte("not a certificate")

	allOK := allReasons(reasonOK, reasonOK, reasonOK, reasonOK, reasonOK)
	for _, tc := range []struct {
		name    string
		leaf    []byte
		precert bool
		chain   [][]byte
		others  [][]byte
		// listed is the get-roots response of the source log.
		listed [][]byte
		want   map[string]string
		// wantPolicy is the leaf checks the entry fails.
		wantPolicy []string
		// wantWithRoot is why lax509 and unlax509 reject the chain as recorded
		// with the tesseract roots, when they accept it without its root.
		wantWithRoot string
		// wantPreIssuer tells whether the first recorded issuer is a
		// precertificate signing certificate.
		wantPreIssuer bool
		// wantAlt is the alternative path expected for unlax509/tesseract_roots.
		wantAlt []string
		check   func(t *testing.T, r *record)
	}{
		{
			name:  "valid chain under a trusted root",
			leaf:  newLeaf(t, ca),
			chain: ders(ca, trusted),
			want:  allOK,
		},
		{
			name:  "leaf issued by a trusted root",
			leaf:  newLeaf(t, trusted),
			chain: ders(trusted),
			want:  allOK,
		},
		{
			// Verify returns the leaf alone when it is a trusted root, which
			// is not the recorded path.
			name:         "leaf that is itself a trusted root, logged with its issuer",
			leaf:         trustedCrossCert.der,
			chain:        ders(trusted),
			want:         allReasons(reasonOK, reasonOK, reasonOKWithoutRoot, reasonOK, reasonOKWithoutRoot),
			wantWithRoot: reasonPathMismatch,
			wantPolicy:   []string{policyNoServerAuth},
		},
		{
			// The source log completed the chain with one of its roots.
			name:   "chain recorded without its root",
			leaf:   newLeaf(t, ca),
			chain:  ders(ca),
			others: ders(trusted),
			want:   allOK,
			check: func(t *testing.T, r *record) {
				for _, k := range []string{"lax509/og_log_roots", "lax509/tesseract_roots", "unlax509/og_log_roots", "unlax509/tesseract_roots"} {
					if got, want := r.Results[k].Anchor, fpOf(trusted.der); got != want {
						t.Errorf("%s anchor = %q, want the trusted root %q", k, got, want)
					}
				}
				if r.Root.SelfSigned {
					t.Errorf("root = %+v, want the last recorded certificate not to be self-signed", r.Root)
				}
			},
		},
		{
			name:   "chain recorded without its root, which TesseraCT does not trust",
			leaf:   newLeaf(t, untrustedCA),
			chain:  ders(untrustedCA),
			others: ders(untrusted),
			want:   allReasons(reasonOK, reasonOK, reasonRootNotTrusted, reasonOK, reasonRootNotTrusted),
		},
		{
			// The roots of the source log cannot be told, but TesseraCT
			// trusts the one that completes the chain.
			name:  "chain recorded without its root, which the archive does not hold",
			leaf:  newLeaf(t, ca),
			chain: ders(ca),
			want:  allReasons(reasonChainInvalid, reasonChainInvalid, reasonOK, reasonChainInvalid, reasonOK),
		},
		{
			// Not self-signed: one of the roots of the source log completes
			// the chain.
			name:   "certificate recorded with no issuer, issued by a root",
			leaf:   lonelyLeaf,
			others: ders(trusted),
			want:   allOK,
			check: func(t *testing.T, r *record) {
				if got, want := r.Results["unlax509/og_log_roots"].Anchor, fpOf(trusted.der); got != want {
					t.Errorf("unlax509/og_log_roots anchor = %q, want the trusted root %q", got, want)
				}
			},
		},
		{
			// It must not be trusted just because it stands alone.
			name: "certificate recorded with no issuer, whose issuer is unknown",
			leaf: newLeaf(t, ca),
			want: allReasons(reasonChainInvalid, reasonChainInvalid, reasonChainInvalid, reasonChainInvalid, reasonChainInvalid),
		},
		{
			name:       "root logged on its own, which the source log lists",
			leaf:       trusted.der,
			listed:     ders(trusted),
			want:       allOK,
			wantPolicy: []string{policyNoServerAuth},
		},
		{
			name:       "root logged on its own, which the source log lists but TesseraCT does not trust",
			leaf:       loneRoot.der,
			listed:     ders(loneRoot),
			want:       allReasons(reasonOK, reasonOK, reasonRootNotTrusted, reasonOK, reasonRootNotTrusted),
			wantPolicy: []string{policyNoServerAuth},
		},
		{
			// Nothing tells that the source log trusted it: it is not
			// trusted just because it stands alone.
			name:       "root logged on its own, which the source log does not list",
			leaf:       loneRoot.der,
			want:       allReasons(reasonChainInvalid, reasonChainInvalid, reasonChainInvalid, reasonChainInvalid, reasonChainInvalid),
			wantPolicy: []string{policyNoServerAuth},
		},
		{
			name:  "root that TesseraCT does not trust",
			leaf:  newLeaf(t, untrustedCA),
			chain: ders(untrustedCA, untrusted),
			want:  allReasons(reasonOK, reasonOK, reasonRootNotTrusted, reasonOK, reasonRootNotTrusted),
		},
		{
			name: "SHA-1 signature",
			leaf: newLeaf(t, rsaCA, func(c *x509.Certificate) {
				c.SignatureAlgorithm = x509.SHA1WithRSA
			}),
			chain: ders(rsaCA, trusted),
			want:  allReasons(reasonOK, reasonOK, reasonOK, reasonChainInvalid, reasonChainInvalid),
			check: func(t *testing.T, r *record) {
				for _, k := range []string{"unlax509/og_log_roots", "unlax509/tesseract_roots"} {
					if got := r.Results[k].Err; !strings.Contains(got, "SHA1") {
						t.Errorf("%s error = %q, want it to mention SHA1", k, got)
					}
				}
			},
		},
		{
			name: "leaf outside the name constraints of its issuer",
			leaf: newLeaf(t, constrainedCA, func(c *x509.Certificate) {
				c.DNSNames = []string{"other.test"}
			}),
			chain: ders(constrainedCA, trusted),
			want:  allOK,
		},
		{
			name:  "chain longer than a path length constraint allows",
			leaf:  newLeaf(t, belowPathLenCA),
			chain: ders(belowPathLenCA, pathLenCA, trusted),
			want:  allOK,
		},
		{
			name: "expired leaf and intermediate",
			leaf: newLeaf(t, expiredCA, func(c *x509.Certificate) {
				c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
			}),
			chain: ders(expiredCA, trusted),
			want:  allOK,
		},
		{
			name: "precertificate",
			leaf: newLeaf(t, ca, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{ctPoison}
			}),
			precert: true,
			chain:   ders(ca, trusted),
			want:    allOK,
		},
		{
			name:          "precertificate issued by a precertificate signing certificate",
			wantPreIssuer: true,
			leaf: newLeaf(t, preIssuer, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{ctPoison}
			}),
			precert: true,
			chain:   ders(preIssuer, ca, trusted),
			want:    allOK,
		},
		{
			name: "precertificate logged as a certificate",
			leaf: newLeaf(t, ca, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{ctPoison}
			}),
			chain:      ders(ca, trusted),
			want:       allOK,
			wantPolicy: []string{policyCertPrecertMismatch},
		},
		{
			name: "precertificate whose CT poison extension is not critical",
			leaf: newLeaf(t, ca, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: oidExtensionCTPoison, Value: asn1.NullBytes}}
			}),
			precert:    true,
			chain:      ders(ca, trusted),
			want:       allOK,
			wantPolicy: []string{policyBadCTPoison},
		},
		{
			name: "leaf without the ServerAuth EKU",
			leaf: newLeaf(t, ca, func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			}),
			chain:      ders(ca, trusted),
			want:       allOK,
			wantPolicy: []string{policyNoServerAuth},
		},
		{
			name:         "recorded root was re-issued, and only the new one is trusted",
			leaf:         newLeaf(t, oldRootCA),
			chain:        ders(oldRootCA, oldRoot),
			want:         allReasons(reasonOK, reasonOK, reasonOKWithoutRoot, reasonOK, reasonOKWithoutRoot),
			wantWithRoot: reasonPathMismatch,
			check: func(t *testing.T, r *record) {
				if !r.Root.SameSubjectKeyInTesseract || r.Root.InTesseract || !r.Root.SelfSigned {
					t.Errorf("root = %+v, want a self-signed root with same_subject_key_in_tesseract only", r.Root)
				}
				for _, k := range []string{"lax509/tesseract_roots", "unlax509/tesseract_roots"} {
					if got, want := r.Results[k].Anchor, fpOf(reissuedRoot.der); got != want {
						t.Errorf("%s anchor = %q, want the re-issued root %q", k, got, want)
					}
				}
			},
		},
		{
			name:   "untrusted root, but the issuer is cross-signed by a trusted one",
			leaf:   newLeaf(t, crossUntrusted),
			chain:  ders(crossUntrusted, untrusted),
			others: ders(crossTrusted, trusted),
			want:   allReasons(reasonOK, reasonOK, reasonRootNotTrusted, reasonOK, reasonRootNotTrusted),
			// The leaf is filled in by the test.
			wantAlt: []string{"", fpOf(crossTrusted.der), fpOf(trusted.der)},
		},
		{
			name:  "unrelated certificate in the middle of the chain",
			leaf:  newLeaf(t, ca),
			chain: ders(unrelatedCA, ca, trusted),
			want:  allReasons(reasonPathMismatch, reasonPathMismatch, reasonPathMismatch, reasonPathMismatch, reasonPathMismatch),
			// Both the engine and the alternative path search find it.
			wantAlt: []string{"", fpOf(ca.der), fpOf(trusted.der)},
		},
		{
			name:  "leaf not signed by its issuer",
			leaf:  forged,
			chain: ders(ca, trusted),
			want:  allReasons(reasonChainInvalid, reasonChainInvalid, reasonChainInvalid, reasonChainInvalid, reasonChainInvalid),
		},
		{
			name:  "leaf that does not parse",
			leaf:  garbage,
			chain: ders(ca, trusted),
			want:  allReasons(reasonParseError, reasonParseError, reasonParseError, reasonParseError, reasonParseError),
		},
		{
			name:  "intermediate that does not parse",
			leaf:  newLeaf(t, ca),
			chain: [][]byte{garbage, trusted.der},
			want:  allReasons(reasonParseError, reasonParseError, reasonParseError, reasonParseError, reasonParseError),
		},
		{
			name:  "root that does not parse, although TesseraCT lists it",
			leaf:  newLeaf(t, ca),
			chain: [][]byte{ca.der, garbage},
			want:  allReasons(reasonParseError, reasonRootUnloadable, reasonRootUnloadable, reasonRootUnloadable, reasonRootUnloadable),
			// The archive holds the real root, which is trusted.
			others:  ders(trusted),
			wantAlt: []string{"", fpOf(ca.der), fpOf(trusted.der)},
		},
	} {
		for _, shortcut := range []bool{false, true} {
			name := tc.name
			if shortcut {
				name += ", shortcut"
			}
			t.Run(name, func(t *testing.T) {
				// TesseraCT lists a root that does not parse: it cannot load it.
				a := newTestAnalyzer(append(ders(trusted, reissuedRoot, trustedCrossCert), garbage), shortcut)
				a.ogLogListed = tc.listed
				r := diagnoseChain(a, tc.leaf, tc.precert, tc.chain, tc.others...)

				if got := reasonsOf(r); !reflect.DeepEqual(got, tc.want) {
					t.Errorf("reasons:\n got %v\nwant %v\nresults: %+v", got, tc.want, r.Results)
				}
				if !reflect.DeepEqual(r.Policy, tc.wantPolicy) {
					t.Errorf("policy = %q, want %q", r.Policy, tc.wantPolicy)
				}
				if r.PreIssuer != tc.wantPreIssuer {
					t.Errorf("pre-issuer = %v, want %v", r.PreIssuer, tc.wantPreIssuer)
				}
				wantAlt := tc.wantAlt
				if wantAlt != nil {
					wantAlt = append([]string{fpOf(tc.leaf)}, wantAlt[1:]...)
				}
				for _, k := range []string{"lax509/tesseract_roots", "unlax509/tesseract_roots"} {
					if got := r.Results[k].Alt; !reflect.DeepEqual(got, wantAlt) {
						t.Errorf("%s alternative path = %v, want %v", k, got, wantAlt)
					}
					if got := r.Results[k].WithRoot; got != tc.wantWithRoot {
						t.Errorf("%s outcome with the root = %q, want %q", k, got, tc.wantWithRoot)
					}
				}
				if wantOK := reflect.DeepEqual(tc.want, allOK) && tc.wantPolicy == nil; r.allOK() != wantOK {
					t.Errorf("allOK() = %v, want %v", r.allOK(), wantOK)
				}
				if tc.check != nil {
					tc.check(t, r)
				}
			})
		}
	}
}

func TestDiagnoseMissingIssuer(t *testing.T) {
	root := newRoot(t, "Root")
	a := newTestAnalyzer(ders(root), false)
	leaf := newLeaf(t, root)
	e := &entry{leaf: leaf, chain: [][sha256.Size]byte{sha256.Sum256(root.der)}}

	archive := newIssuerSet(nil, a.engines)
	a.setOGLogRoots(archive)
	r := a.diagnose(e, parseLeaf(leaf), archive)

	want := allReasons(reasonIssuerMissing, reasonIssuerMissing, reasonIssuerMissing, reasonIssuerMissing, reasonIssuerMissing)
	if got := reasonsOf(r); !reflect.DeepEqual(got, want) {
		t.Errorf("reasons = %v, want %v", got, want)
	}
}

func TestPolicy(t *testing.T) {
	root := newRoot(t, "Root")
	a := newTestAnalyzer(ders(root), false)
	start, limit := time.Now().Add(48*time.Hour), time.Now().Add(72*time.Hour)
	a.notAfterStart, a.notAfterLimit = &start, &limit

	for _, tc := range []struct {
		name         string
		notAfter     time.Time
		noServerAuth bool
		want         []string
	}{
		{name: "before the temporal interval", notAfter: start.Add(-time.Hour), want: []string{policyNotAfterTooEarly}},
		{name: "inside the temporal interval", notAfter: start.Add(time.Hour)},
		{name: "after the temporal interval", notAfter: limit.Add(time.Hour), want: []string{policyNotAfterTooLate}},
		{
			// Failed checks always come in the same order.
			name:         "after the temporal interval, without the ServerAuth EKU",
			notAfter:     limit.Add(time.Hour),
			noServerAuth: true,
			want:         []string{policyNotAfterTooLate, policyNoServerAuth},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := newLeaf(t, root, func(c *x509.Certificate) {
				c.NotAfter = tc.notAfter
				if tc.noServerAuth {
					c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
				}
			})

			r := diagnoseChain(a, leaf, false, ders(root))

			if !reflect.DeepEqual(r.Policy, tc.want) {
				t.Errorf("policy = %q, want %q", r.Policy, tc.want)
			}
		})
	}
}

func TestSampler(t *testing.T) {
	root := newRoot(t, "Root")
	other := newRoot(t, "Other Root")
	leaf := parseLeaf(newLeaf(t, root))
	chain := [][sha256.Size]byte{sha256.Sum256(root.der)}
	otherChain := [][sha256.Size]byte{sha256.Sum256(other.der)}

	t.Run("off", func(t *testing.T) {
		s := newSampler(0, 0)
		for i := range 10 {
			if !s.take(&entry{index: int64(i), chain: chain}, leaf) {
				t.Fatalf("entry %d was skipped without sampling", i)
			}
		}
	})
	t.Run("a few per class", func(t *testing.T) {
		s := newSampler(2, 0)
		taken := map[string]int{}
		for i := range 10 {
			for name, e := range map[string]*entry{
				"cert":        {index: int64(i), chain: chain},
				"precert":     {index: int64(i), chain: chain, precert: true},
				"other chain": {index: int64(i), chain: otherChain},
			} {
				if s.take(e, leaf) {
					taken[name]++
				}
			}
		}
		if want := map[string]int{"cert": 2, "precert": 2, "other chain": 2}; !reflect.DeepEqual(taken, want) {
			t.Errorf("taken = %v, want %v", taken, want)
		}
	})
	t.Run("leaves that do not parse are always taken", func(t *testing.T) {
		s := newSampler(1, 0)
		for i := range 3 {
			if !s.take(&entry{index: int64(i), chain: chain}, parseLeaf([]byte("garbage"))) {
				t.Fatalf("entry %d was skipped", i)
			}
		}
	})
	t.Run("fraction of the rest", func(t *testing.T) {
		s := newSampler(1, 0.5)
		taken := 0
		for i := range 2000 {
			if s.take(&entry{index: int64(i), chain: chain}, leaf) {
				taken++
			}
		}
		if taken < 800 || taken > 1200 {
			t.Errorf("took %d entries of 2000, want about half", taken)
		}
	})
}
