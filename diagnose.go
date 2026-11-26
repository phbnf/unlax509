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
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/phbnf/unlax509/internal/lax509"
	"github.com/phbnf/unlax509/internal/relax"
)

// Reasons a validator gives for an entry, for one root set: ok, or why the
// chain the log recorded is rejected.
const (
	// reasonOK: the chain verifies along the path the log recorded.
	reasonOK = "ok"
	// reasonOKWithoutRoot: the chain only verifies if the submitter leaves the
	// last recorded certificate out. The root set holds another certificate
	// for the same root, typically a re-issued one.
	reasonOKWithoutRoot = "ok_without_root"
	// reasonParseError: crypto/x509 cannot parse the leaf or an intermediate.
	reasonParseError = "fail_parse_error"
	// reasonRootUnloadable: crypto/x509 cannot parse the recorded root, so
	// TesseraCT could not load it as a trusted root.
	reasonRootUnloadable = "fail_root_unloadable"
	// reasonChainInvalid: the chain does not verify, even with the roots of
	// the source log.
	reasonChainInvalid = "fail_chain_invalid"
	// reasonSigCheckLimit: path building gave up after too many signature
	// checks.
	reasonSigCheckLimit = "fail_sig_check_limit"
	// reasonPathMismatch: the certificate verifies, but along a path that is
	// not the chain the log recorded. TesseraCT only accepts the submitted
	// chain, as RFC 6962 requires.
	reasonPathMismatch = "fail_path_mismatch"
	// reasonRootNotTrusted: the chain is valid, but its root is not in the
	// root set.
	reasonRootNotTrusted = "fail_root_not_trusted"
	// reasonIssuerMissing: the archive does not hold an issuer the entry
	// references. This is a problem with the archive, not with the chain.
	reasonIssuerMissing = "fail_issuer_missing"
	// reasonUnexpected: an outcome the diagnosis does not account for.
	reasonUnexpected = "fail_unexpected"
)

// Root sets.
const (
	// setOGLog trusts the roots of the source log: the ones it lists, and the
	// ones found in its archive.
	setOGLog = "og_log_roots"
	// setTesseract trusts the roots of a TesseraCT log.
	setTesseract = "tesseract_roots"
)

// keyCTGo names the result of the certificate-transparency-go reference,
// which only runs with the roots of the source log.
const keyCTGo = "ctgo/" + setOGLog

// cert is a certificate of the archive, parsed with crypto/x509 as TesseraCT
// does.
type cert struct {
	fp  [sha256.Size]byte
	der []byte
	// x is nil if err is not.
	x   *x509.Certificate
	err error
	// relaxed is relax.Relax(x). Only set for issuers: leaves are relaxed
	// when they are verified.
	relaxed *x509.Certificate
}

func parseLeaf(der []byte) *cert {
	c := &cert{fp: sha256.Sum256(der), der: der}
	c.x, c.err = x509.ParseCertificate(der)
	return c
}

func parseIssuer(der []byte) *cert {
	c := parseLeaf(der)
	if c.err == nil {
		c.relaxed = relax.Relax(c.x)
	}
	return c
}

// engine is a chain verification library. Its pools are opaque to callers,
// and only hold certificates that parse.
type engine interface {
	name() string
	newPool(certs []*cert) any
	// verify returns the chains from leaf to a certificate of roots, going
	// through intermediates.
	verify(leaf *cert, intermediates, roots any) ([][]*x509.Certificate, error)
}

// laxEngine verifies chains as TesseraCT does at
// transparency-dev/tesseract@36e50a16 (internal/ct/chain_validation.go), with
// lax509 and SHA-1 signatures allowed, which is the default.
type laxEngine struct{}

func (laxEngine) name() string { return "lax509" }

func (laxEngine) newPool(certs []*cert) any {
	p := lax509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c.x)
	}
	return p
}

func (laxEngine) verify(leaf *cert, intermediates, roots any) ([][]*x509.Certificate, error) {
	return lax509.Verify(leaf.x, lax509.VerifyOptions{
		Roots:         roots.(*lax509.CertPool),
		Intermediates: intermediates.(*lax509.CertPool),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AcceptSHA1:    true,
	})
}

// unlaxEngine verifies chains as transparency-dev/tesseract#557 does at
// e59405c1 (internal/ct/chain_validation.go): crypto/x509 on relaxed copies
// of the certificates.
type unlaxEngine struct{}

func (unlaxEngine) name() string { return "unlax509" }

func (unlaxEngine) newPool(certs []*cert) any {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c.relaxed)
	}
	return p
}

func (unlaxEngine) verify(leaf *cert, intermediates, roots any) ([][]*x509.Certificate, error) {
	return relax.Relax(leaf.x).Verify(x509.VerifyOptions{
		Roots:         roots.(*x509.CertPool),
		Intermediates: intermediates.(*x509.CertPool),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   relax.RelaxedVerificationTime,
	})
}

// rootSet is a set of trusted roots.
type rootSet struct {
	name string
	// byFP holds every root of the set, including those that do not parse.
	byFP map[[sha256.Size]byte]*cert
	// subjectKeys identifies the roots that parse by subject and public key.
	subjectKeys map[[sha256.Size]byte]bool
	// pools maps an engine name to a pool of the roots that parse.
	pools      map[string]any
	unparsable int
}

func newRootSet(name string, ders [][]byte, engines []engine) *rootSet {
	s := &rootSet{
		name:        name,
		byFP:        map[[sha256.Size]byte]*cert{},
		subjectKeys: map[[sha256.Size]byte]bool{},
		pools:       map[string]any{},
	}
	var parsed []*cert
	for _, der := range ders {
		c := parseIssuer(der)
		if _, ok := s.byFP[c.fp]; ok {
			continue
		}
		s.byFP[c.fp] = c
		if c.err != nil {
			s.unparsable++
			continue
		}
		parsed = append(parsed, c)
		s.subjectKeys[subjectKey(c.x)] = true
	}
	for _, e := range engines {
		s.pools[e.name()] = e.newPool(parsed)
	}
	return s
}

func subjectKey(c *x509.Certificate) [sha256.Size]byte {
	h := sha256.New()
	h.Write(c.RawSubject)
	h.Write(c.RawSubjectPublicKeyInfo)
	return [sha256.Size]byte(h.Sum(nil))
}

// issuerSet holds every issuer of a log.
type issuerSet struct {
	byFP map[[sha256.Size]byte]*cert
	// pools maps an engine name to a pool of the issuers that parse.
	pools      map[string]any
	unparsable int
}

func newIssuerSet(certs []*cert, engines []engine) *issuerSet {
	s := &issuerSet{byFP: map[[sha256.Size]byte]*cert{}, pools: map[string]any{}}
	var parsed []*cert
	for _, c := range certs {
		if _, ok := s.byFP[c.fp]; ok {
			continue
		}
		s.byFP[c.fp] = c
		if c.err != nil {
			s.unparsable++
			continue
		}
		parsed = append(parsed, c)
	}
	for _, e := range engines {
		s.pools[e.name()] = e.newPool(parsed)
	}
	return s
}

// result is what a validator says about an entry, for one root set.
type result struct {
	Reason string `json:"r"`
	Err    string `json:"err,omitempty"`
	// Anchor is the fingerprint of the trusted root the accepted path ends
	// at, when that is not the last certificate the log recorded: the chain
	// was recorded without its root, or another certificate of the same root
	// is trusted.
	Anchor string `json:"anchor,omitempty"`
	// WithRoot is set when Reason is reasonOKWithoutRoot: the reason the
	// chain is rejected as recorded, with its last certificate. Err is the
	// error of that attempt, if any.
	WithRoot string `json:"with_root,omitempty"`
	// Alt is another path that verifies, built from all the issuers of the
	// log: fingerprints from the leaf to a root of the root set. It is only
	// looked for when the recorded chain is not accepted.
	Alt []string `json:"alt,omitempty"`
	// AltErr is set when the search for Alt hit the signature check limit.
	AltErr string `json:"alt_err,omitempty"`
}

// outcome names what a validator makes of an entry with one root set, in
// summaries. key is the "<validator>/<root set>" of the result, and hasIssuers
// tells whether the log recorded any issuer for the entry.
//
// It is "ok" if the recorded chain is accepted. Otherwise it starts with the
// reason the recorded chain is rejected, followed by what was tried next, in
// order, and whether that worked:
//
//	fail_path_mismatch:ok_without_root
//	fail_path_mismatch:fail_without_root+ok_with_other_chain
//	fail_root_not_trusted:fail_without_root+fail_with_other_chain
//
// Only what was tried is listed. Leaving the last certificate out is only
// tried with the tesseract_roots set, see diagnoseEngine, and there is none
// to leave out if the log recorded no issuer. ctgo is only given the recorded
// chain, and no other chain is looked for with sunlight, which builds no path.
// Nothing is tried if a certificate does not parse or is missing.
func outcome(key string, r result, hasIssuers bool) string {
	switch {
	case r.Reason == reasonOK:
		return reasonOK
	case r.Reason == reasonOKWithoutRoot:
		return strings.TrimPrefix(r.WithRoot+":"+reasonOKWithoutRoot, ":")
	case key == keyCTGo, key == keySunlightOGLog, r.Reason == reasonParseError, r.Reason == reasonIssuerMissing:
		return r.Reason
	case key == keySunlightTesseract:
		// sunlight builds no path: no other chain is looked for.
		if hasIssuers {
			return r.Reason + ":fail_without_root"
		}
		return r.Reason
	}
	var next []string
	// A root that cannot be loaded is no better left out: the chain can only
	// be accepted through another root.
	if strings.HasSuffix(key, "/"+setTesseract) && hasIssuers && r.Reason != reasonRootUnloadable {
		next = append(next, "fail_without_root")
	}
	if len(r.Alt) > 0 {
		next = append(next, "ok_with_other_chain")
	} else {
		next = append(next, "fail_with_other_chain")
	}
	return r.Reason + ":" + strings.Join(next, "+")
}

// lastInfo describes the last certificate the log recorded for an entry:
// normally, the root.
type lastInfo struct {
	SHA256  string `json:"sha256"`
	Subject string `json:"subject,omitempty"`
	// SelfSigned is false when the recorded chain stops at an intermediate.
	SelfSigned bool `json:"self_signed"`
	// InOGLogGetRoots tells whether the certificate is in the get-roots
	// snapshot of the source log.
	InOGLogGetRoots bool `json:"in_og_log_get_roots"`
	InTesseract     bool `json:"in_tesseract"`
	// SameSubjectKeyInTesseract is set when the certificate is not in the
	// tesseract set, but another one with its subject and public key is.
	SameSubjectKeyInTesseract bool `json:"same_subject_key_in_tesseract,omitempty"`
}

// record is the diagnosis of one entry.
type record struct {
	Index   int64 `json:"i"`
	Precert bool  `json:"precert,omitempty"`
	// Leaf is the fingerprint of the certificate, or of the precertificate
	// as it was submitted.
	Leaf string `json:"leaf"`
	// Chain holds the fingerprints of the issuers the log recorded, from the
	// issuer of the leaf to the root.
	Chain []string `json:"chain"`
	// PreIssuer tells whether the first certificate of Chain is a
	// precertificate signing certificate.
	PreIssuer bool `json:"pre_issuer,omitempty"`
	// Policy lists the checks TesseraCT runs on the leaf before verifying
	// the chain that this entry fails, such as policyNoServerAuth.
	Policy []string `json:"policy,omitempty"`
	// Results is keyed by "<validator>/<root set>", such as
	// "unlax509/tesseract_roots". ctgo only runs with the og_log_roots set.
	Results map[string]result `json:"results"`
	// Root describes the last recorded certificate, or the leaf if the log
	// recorded no issuer.
	Root *lastInfo `json:"root,omitempty"`
}

// analyzer diagnoses entries.
type analyzer struct {
	engines []engine
	// ogLogListed holds the get-roots snapshot of the source log.
	ogLogListed [][]byte
	// ogLog holds every root the source log is known to have trusted: the
	// get-roots snapshot, and the self-signed issuers of the archive. It is
	// set by setOGLogRoots.
	ogLog *rootSet
	// tesseract holds the roots of the TesseraCT log.
	tesseract *rootSet
	// useCTGo turns the certificate-transparency-go reference on. ctgo is
	// set by setOGLogRoots.
	useCTGo bool
	ctgo    *ctgoValidator
	// useSunlight turns the chain verifier of Sunlight on. sunlight is set
	// by setOGLogRoots, from the roots and the temporal interval of the log.
	useSunlight bool
	sunlight    *sunlightValidator
	// tesseractListed holds the roots of the TesseraCT log, in the order of
	// its get-roots.
	tesseractListed [][]byte
	// shortcut reuses the og_log_roots result of an engine for the tesseract set
	// when the path ends at a tesseract root, instead of verifying again.
	shortcut bool
	// notAfterStart and notAfterLimit are the temporal interval of the log.
	notAfterStart, notAfterLimit *time.Time
	requireServerAuth            bool

	listed map[[sha256.Size]byte]bool
}

// selfSigned tells whether c is a root certificate: its subject is its
// issuer, and its own key verifies its signature.
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	if err == nil {
		return true
	}
	// crypto/x509 refuses to check some old algorithms, such as MD5: go by
	// the names for those.
	var insecure x509.InsecureAlgorithmError
	return errors.As(err, &insecure) || errors.Is(err, x509.ErrUnsupportedAlgorithm)
}

// setOGLogRoots makes the og_log_roots set: the get-roots snapshot of the
// source log, and the self-signed issuers of its archive. The latter are the
// roots the log used, whether or not it still lists them.
//
// The temporal interval of the log has to be set before.
//
// It returns the number of roots that only the archive provided.
func (a *analyzer) setOGLogRoots(issuers *issuerSet) int {
	a.listed = map[[sha256.Size]byte]bool{}
	ders := make([][]byte, 0, len(a.ogLogListed))
	for _, der := range a.ogLogListed {
		a.listed[sha256.Sum256(der)] = true
		ders = append(ders, der)
	}
	fromArchive := 0
	for fp, c := range issuers.byFP {
		if c.err == nil && selfSigned(c.x) && !a.listed[fp] {
			ders = append(ders, c.der)
			fromArchive++
		}
	}
	a.ogLog = newRootSet(setOGLog, ders, a.engines)
	a.ctgo = nil
	if a.useCTGo {
		a.ctgo = newCTGoValidator(ders)
	}
	a.sunlight = nil
	if a.useSunlight {
		// Sunlight uses the first root with the right name and key: give
		// it the roots in the same order every time.
		ordered := slices.Clone(ders)
		slices.SortFunc(ordered[len(a.ogLogListed):], bytes.Compare)
		a.sunlight = newSunlightValidator(ordered, a.tesseractListed, a.notAfterStart, a.notAfterLimit, a.shortcut)
	}
	return fromArchive
}

// diagnose runs every validator on an entry.
func (a *analyzer) diagnose(e *entry, leaf *cert, issuers *issuerSet) *record {
	rec := &record{
		Index:   e.index,
		Precert: e.precert,
		Leaf:    hex.EncodeToString(leaf.fp[:]),
		Chain:   make([]string, 0, len(e.chain)),
		Results: map[string]result{},
	}
	for _, fp := range e.chain {
		rec.Chain = append(rec.Chain, hex.EncodeToString(fp[:]))
	}

	submitted := []*cert{leaf}
	raw := [][]byte{leaf.der}
	for i, fp := range e.chain {
		c, ok := issuers.byFP[fp]
		if !ok {
			r := result{Reason: reasonIssuerMissing, Err: fmt.Sprintf("issuer %d (%x) is not in the archive", i, fp)}
			if a.ctgo != nil {
				rec.Results[keyCTGo] = r
			}
			if a.sunlight != nil {
				rec.Results[keySunlightOGLog] = r
				rec.Results[keySunlightTesseract] = r
			}
			for _, eng := range a.engines {
				rec.Results[eng.name()+"/"+setOGLog] = r
				rec.Results[eng.name()+"/"+setTesseract] = r
			}
			return rec
		}
		submitted = append(submitted, c)
		raw = append(raw, c.der)
	}

	rec.PreIssuer = len(submitted) > 1 && isPreIssuer(submitted[1])
	rec.Root = a.lastInfo(submitted[len(submitted)-1])
	rec.Policy = a.policy(e, leaf)
	if a.ctgo != nil {
		rec.Results[keyCTGo] = a.ctgo.validate(raw)
	}
	if a.sunlight != nil {
		rec.Results[keySunlightOGLog], rec.Results[keySunlightTesseract] = a.sunlight.validate(raw, e.precert)
	}
	for _, eng := range a.engines {
		ogLog, tesseract := a.diagnoseEngine(eng, submitted, issuers)
		rec.Results[eng.name()+"/"+setOGLog] = ogLog
		rec.Results[eng.name()+"/"+setTesseract] = tesseract
	}
	return rec
}

func (a *analyzer) lastInfo(last *cert) *lastInfo {
	info := &lastInfo{SHA256: hex.EncodeToString(last.fp[:]), InOGLogGetRoots: a.listed[last.fp]}
	_, info.InTesseract = a.tesseract.byFP[last.fp]
	if last.err == nil {
		info.Subject = last.x.Subject.String()
		info.SelfSigned = selfSigned(last.x)
		info.SameSubjectKeyInTesseract = !info.InTesseract && a.tesseract.subjectKeys[subjectKey(last.x)]
	}
	return info
}

var (
	oidExtensionCTPoison        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	oidExtKeyUsageCTPreIssuance = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4}
)

// isPreIssuer tells whether c is a precertificate signing certificate: it has
// the Certificate Transparency EKU of RFC 6962.
func isPreIssuer(c *cert) bool {
	return c.err == nil && slices.ContainsFunc(c.x.UnknownExtKeyUsage, oidExtKeyUsageCTPreIssuance.Equal)
}

// Leaf checks that an entry can fail, see policy. Summaries name entries
// after them.
const (
	// policyNotAfterTooEarly: NotAfter is before the temporal interval of
	// the log.
	policyNotAfterTooEarly = "notafter_too_early"
	// policyNotAfterTooLate: NotAfter is after the temporal interval of the
	// log.
	policyNotAfterTooLate = "notafter_too_late"
	// policyNoServerAuth: the leaf has no ServerAuth EKU.
	policyNoServerAuth = "no_server_auth"
	// policyBadCTPoison: the CT poison extension is not critical, or not an
	// ASN.1 NULL.
	policyBadCTPoison = "bad_ct_poison"
	// policyCertPrecertMismatch: a precertificate logged as a certificate, or
	// the reverse.
	policyCertPrecertMismatch = "cert_precert_mismatch"
)

// policy runs the checks TesseraCT makes on the leaf, besides verifying its
// chain. It returns the ones that fail, always in the same order.
func (a *analyzer) policy(e *entry, leaf *cert) []string {
	if leaf.err != nil {
		return nil
	}
	var out []string
	if a.notAfterStart != nil && leaf.x.NotAfter.Before(*a.notAfterStart) {
		out = append(out, policyNotAfterTooEarly)
	}
	if a.notAfterLimit != nil && !leaf.x.NotAfter.Before(*a.notAfterLimit) {
		out = append(out, policyNotAfterTooLate)
	}
	if a.requireServerAuth && !slices.Contains(leaf.x.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		out = append(out, policyNoServerAuth)
	}
	poisoned, valid := false, true
	for _, ext := range leaf.x.Extensions {
		if ext.Id.Equal(oidExtensionCTPoison) {
			poisoned = true
			valid = ext.Critical && bytes.Equal(asn1.NullBytes, ext.Value)
			break
		}
	}
	switch {
	case !valid:
		out = append(out, policyBadCTPoison)
	case poisoned != e.precert:
		out = append(out, policyCertPrecertMismatch)
	}
	return out
}

// diagnoseEngine tells whether an engine accepts the submitted chain, leaf
// first, with the og_log_roots and with the tesseract_roots sets, and why not.
func (a *analyzer) diagnoseEngine(eng engine, submitted []*cert, issuers *issuerSet) (ogLog, tesseract result) {
	leaf, last := submitted[0], submitted[len(submitted)-1]
	ogLogPool, tesseractPool := a.ogLog.pools[eng.name()], a.tesseract.pools[eng.name()]

	// TesseraCT parses every submitted certificate before anything else.
	if leaf.err != nil {
		r := result{Reason: reasonParseError, Err: "leaf: " + leaf.err.Error()}
		return r, r
	}
	for i, c := range submitted[1:] {
		if c.err == nil {
			continue
		}
		if c != last {
			r := result{Reason: reasonParseError, Err: fmt.Sprintf("issuer %d: %v", i, c.err)}
			return r, r
		}
		// TesseraCT cannot load this root: whatever the root set, the chain
		// can only be accepted through another root.
		ogLog = result{Reason: reasonRootUnloadable, Err: last.err.Error()}
		tesseract = ogLog
		a.findAlt(eng, leaf, issuers, &ogLog, ogLogPool)
		a.findAlt(eng, leaf, issuers, &tesseract, tesseractPool)
		return ogLog, tesseract
	}

	// Try 1: the recorded chain, with the roots of the source log.
	intermediates := eng.newPool(submitted[1:])
	chains, err := eng.verify(leaf, intermediates, ogLogPool)
	ogLog, path := classify(submitted, chains, err)
	anchor := last.fp
	if ogLog.Reason == reasonOK {
		anchor = sha256.Sum256(path[len(path)-1].Raw)
		ogLog.Anchor = anchorIfNot(last, anchor)
	} else {
		a.findAlt(eng, leaf, issuers, &ogLog, ogLogPool)
	}

	// The root the path ends at is trusted if TesseraCT lists it and can load
	// it: a root that crypto/x509 cannot parse is in no pool.
	listed, isListed := a.tesseract.byFP[anchor]
	anchorTrusted := isListed && listed.err == nil
	_, leafIsRoot := a.tesseract.byFP[leaf.fp]
	if a.shortcut && ogLog.Reason == reasonOK && anchorTrusted && !leafIsRoot {
		// The path found above ends at a TesseraCT root, so it is expected
		// to be found again. Verify treats a leaf that is itself a trusted
		// root differently, hence leafIsRoot.
		return ogLog, result{Reason: reasonOK, Anchor: ogLog.Anchor}
	}

	// Try 2: the recorded chain, with the TesseraCT roots.
	chains, err = eng.verify(leaf, intermediates, tesseractPool)
	tesseract, path = classify(submitted, chains, err)
	if tesseract.Reason == reasonOK {
		tesseract.Anchor = anchorIfNot(last, sha256.Sum256(path[len(path)-1].Raw))
		return ogLog, tesseract
	}
	if len(submitted) > 1 {
		// Try 3: without its last certificate. RFC 6962 lets submitters
		// leave the root out.
		withoutLast := submitted[:len(submitted)-1]
		chains, err := eng.verify(leaf, eng.newPool(withoutLast[1:]), tesseractPool)
		if r, path := classify(withoutLast, chains, err); r.Reason == reasonOK {
			return ogLog, result{
				Reason:   reasonOKWithoutRoot,
				WithRoot: tesseract.Reason,
				Err:      tesseract.Err,
				Anchor:   anchorIfNot(last, sha256.Sum256(path[len(path)-1].Raw)),
			}
		}
	}
	switch {
	case ogLog.Reason != reasonOK:
		// The chain is the problem, whatever the roots.
		tesseract = result{Reason: ogLog.Reason, Err: ogLog.Err}
	case !anchorTrusted:
		tesseract = result{Reason: reasonRootNotTrusted, Err: tesseract.Err}
	case tesseract.Reason == reasonPathMismatch:
		// The leaf is itself a TesseraCT root: Verify returns it alone.
	default:
		tesseract = result{Reason: reasonUnexpected, Err: strings.TrimSuffix(tesseract.Reason+": "+tesseract.Err, ": ")}
	}
	a.findAlt(eng, leaf, issuers, &tesseract, tesseractPool)
	return ogLog, tesseract
}

// anchorIfNot returns the hex fingerprint of anchor, unless it is last.
func anchorIfNot(last *cert, anchor [sha256.Size]byte) string {
	if anchor == last.fp {
		return ""
	}
	return hex.EncodeToString(anchor[:])
}

// classify applies the checks TesseraCT runs on the outcome of Verify. If the
// chain is accepted, it also returns the verified path.
func classify(submitted []*cert, chains [][]*x509.Certificate, err error) (result, []*x509.Certificate) {
	if err != nil {
		if isSigCheckLimit(err) {
			return result{Reason: reasonSigCheckLimit, Err: err.Error()}, nil
		}
		return result{Reason: reasonChainInvalid, Err: err.Error()}, nil
	}
	if len(chains) == 0 {
		return result{Reason: reasonChainInvalid, Err: "no path to root found"}, nil
	}
	for _, chain := range chains {
		if chainsEquivalent(submitted, chain) {
			return result{Reason: reasonOK}, chain
		}
	}
	return result{Reason: reasonPathMismatch}, nil
}

// chainsEquivalent mirrors TesseraCT's: the verified chain must be the
// submitted one, followed by a root if the submitted one has none.
func chainsEquivalent(submitted []*cert, verified []*x509.Certificate) bool {
	if len(submitted) != len(verified) && len(submitted) != len(verified)-1 {
		return false
	}
	for i, c := range submitted {
		if !bytes.Equal(c.der, verified[i].Raw) {
			return false
		}
	}
	return true
}

func isSigCheckLimit(err error) bool {
	return strings.Contains(err.Error(), "signature check attempts limit reached")
}

// findAlt looks for any path from leaf to one of the root pools, going through
// any issuer of the log, and records the first one in r.
func (a *analyzer) findAlt(eng engine, leaf *cert, issuers *issuerSet, r *result, roots ...any) {
	for _, pool := range roots {
		chains, err := eng.verify(leaf, issuers.pools[eng.name()], pool)
		if err != nil {
			if isSigCheckLimit(err) {
				r.AltErr = reasonSigCheckLimit
			}
			continue
		}
		if len(chains) == 0 {
			continue
		}
		r.Alt, r.AltErr = nil, ""
		for _, c := range chains[0] {
			fp := sha256.Sum256(c.Raw)
			r.Alt = append(r.Alt, hex.EncodeToString(fp[:]))
		}
		return
	}
}
