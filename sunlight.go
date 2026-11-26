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
	"encoding/hex"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/phbnf/unlax509/internal/sunlight/chain"
)

// The results of the chain verifier of Sunlight, with each root set.
const (
	sunlightName         = "sunlight"
	keySunlightOGLog     = sunlightName + "/" + setOGLog
	keySunlightTesseract = sunlightName + "/" + setTesseract
)

// sunlightBlockedKeys are the keys Sunlight blocks by default: the
// defaultBlockedSPKIs of cmd/sunlight at the commit the chain package is
// copied from. They are the ones crypto/x509 and TesseraCT block.
var sunlightBlockedKeys = []string{
	"ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
	"49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
	"e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
	"5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
	"43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
	"63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
	"ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
	"92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
}

// sunlightValidator validates chains with the chain verifier that
// FiloSottile/sunlight#80 gives Sunlight, set up as Sunlight sets it up for a
// log of TLS certificates, see addChainOrPreChain in its internal/ctlog: the
// leaf needs the ServerAuth EKU and a NotAfter in the interval of the log,
// and the default keys are blocked.
//
// It is given the recorded chain, with each root set. If it rejects it with
// the TesseraCT roots, it is given the chain without its last certificate, as
// a submitter that leaves the root out would send it: what diagnoseEngine
// does for lax509 and unlax509. It builds no path, so no other chain is looked
// for.
type sunlightValidator struct {
	ogLog, tesseract *chain.Verifier
	// inTesseract holds the fingerprints of the roots of tesseract.
	inTesseract map[[sha256.Size]byte]bool
	// shortcut does not verify again with the tesseract roots a chain that
	// is accepted with the roots of the source log, up to one of the
	// tesseract roots.
	shortcut bool
}

// newSunlightValidator returns a validator for a log that accepts leaves with
// a NotAfter from notAfterStart to notAfterLimit, if they are set.
func newSunlightValidator(ogLog, tesseract [][]byte, notAfterStart, notAfterLimit *time.Time, shortcut bool) *sunlightValidator {
	v := &sunlightValidator{inTesseract: map[[sha256.Size]byte]bool{}, shortcut: shortcut}
	var blocked [][sha256.Size]byte
	for _, s := range sunlightBlockedKeys {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != sha256.Size {
			panic("invalid blocked key " + s)
		}
		blocked = append(blocked, [sha256.Size]byte(b))
	}
	verifier := func(roots [][]byte, loaded func(der []byte)) (*chain.Verifier, int) {
		pool, unloadable := &chain.Roots{}, 0
		for _, der := range roots {
			if err := pool.Add(der); err != nil {
				unloadable++
				continue
			}
			loaded(der)
		}
		vv := &chain.Verifier{Roots: pool, ExtKeyUsage: chain.ServerAuth, BlockedKeys: blocked}
		if notAfterStart != nil {
			vv.NotAfterStart = *notAfterStart
		}
		if notAfterLimit != nil {
			vv.NotAfterLimit = *notAfterLimit
		}
		return vv, unloadable
	}
	var ogLogUnloadable, tesseractUnloadable int
	v.ogLog, ogLogUnloadable = verifier(ogLog, func([]byte) {})
	v.tesseract, tesseractUnloadable = verifier(tesseract, func(der []byte) { v.inTesseract[sha256.Sum256(der)] = true })
	log.Printf("%s: cannot load %d of the %d %s, and %d of the %d %s", sunlightName, ogLogUnloadable, len(ogLog), setOGLog, tesseractUnloadable, len(tesseract), setTesseract)
	return v
}

// validate validates raw, a leaf followed by the issuers the log recorded,
// with each root set. precert tells whether the log recorded the leaf as a
// precertificate.
func (v *sunlightValidator) validate(raw [][]byte, precert bool) (ogLog, tesseract result) {
	verified, err := v.ogLog.Verify(raw, precert)
	ogLog = sunlightResult(raw, verified, err)
	if v.shortcut && err == nil {
		anchor := verified.Chain[len(verified.Chain)-1]
		if v.inTesseract[sha256.Sum256(anchor)] {
			// The chain is accepted up to a tesseract root, which is
			// expected to be found again, unless the chain ends with
			// another one.
			tesseract = result{Reason: reasonOK}
			if !v.inTesseract[sha256.Sum256(raw[len(raw)-1])] {
				tesseract.Anchor = ogLog.Anchor
			}
			return ogLog, tesseract
		}
	}
	verified, err = v.tesseract.Verify(raw, precert)
	tesseract = sunlightResult(raw, verified, err)
	if err != nil && len(raw) > 1 {
		// Without its last certificate.
		if verified, err := v.tesseract.Verify(raw[:len(raw)-1], precert); err == nil {
			tesseract = result{
				Reason:   reasonOKWithoutRoot,
				WithRoot: tesseract.Reason,
				Err:      tesseract.Err,
				Anchor:   sunlightResult(raw, verified, nil).Anchor,
			}
		}
	}
	return ogLog, tesseract
}

// sunlightResult turns what the verifier returns for the chain raw into a
// result. The reason of a rejection is the one the chain package gives, such
// as unknown-root, as fail_unknown_root: its documentation lists them.
func sunlightResult(raw [][]byte, verified *chain.Verified, err error) result {
	if err != nil {
		var e *chain.Error
		if !errors.As(err, &e) {
			return result{Reason: reasonUnexpected, Err: err.Error()}
		}
		return result{Reason: "fail_" + strings.ReplaceAll(e.Reason, "-", "_"), Err: err.Error()}
	}
	r := result{Reason: reasonOK}
	if anchor := verified.Chain[len(verified.Chain)-1]; !bytes.Equal(anchor, raw[len(raw)-1]) {
		fp := sha256.Sum256(anchor)
		r.Anchor = hex.EncodeToString(fp[:])
	}
	return r
}
