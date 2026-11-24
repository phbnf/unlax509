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
	"errors"
	"fmt"
	"time"

	"github.com/google/certificate-transparency-go/trillian/ctfe"
	ctx509 "github.com/google/certificate-transparency-go/x509"
	ctx509util "github.com/google/certificate-transparency-go/x509util"
)

// ctgoValidator validates chains as an RFC 6962 CTFE log does, with
// certificate-transparency-go's fork of crypto/x509. It is the reference: the
// source log accepted every chain of the archive with code like this.
//
// It only runs with the roots of the source log.
type ctgoValidator struct {
	opts ctfe.CertValidationOpts
}

func newCTGoValidator(roots [][]byte) *ctgoValidator {
	pool := ctx509util.NewPEMCertPool()
	for _, der := range roots {
		if c, err := ctx509.ParseCertificate(der); !ctx509.IsFatal(err) {
			pool.AddCert(c)
		}
	}
	return &ctgoValidator{opts: ctgoOpts(pool)}
}

// ctgoOpts sets no time, CA or EKU restriction: the leaf checks are reported
// separately, as policy.
func ctgoOpts(roots *ctx509util.PEMCertPool) ctfe.CertValidationOpts {
	return ctfe.NewCertValidationOpts(roots, time.Time{}, false, false, nil, nil, false, nil)
}

// validate validates raw, a leaf followed by the issuers the log recorded.
func (v *ctgoValidator) validate(raw [][]byte) result {
	_, err := ctfe.ValidateChain(raw, v.opts)
	switch {
	case err == nil:
		return result{Reason: reasonOK}
	case errors.Is(err, ctfe.ErrNoRFCCompliantPathFound):
		return result{Reason: reasonPathMismatch}
	}
	// ValidateChain returns parsing and verification errors alike.
	for i, der := range raw {
		if _, perr := ctx509.ParseCertificate(der); ctx509.IsFatal(perr) {
			return result{Reason: reasonParseError, Err: fmt.Sprintf("cert %d: %v", i, perr)}
		}
	}
	return result{Reason: reasonChainInvalid, Err: err.Error()}
}
