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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

// getRootsResponse is the response of the RFC 6962 get-roots endpoint.
type getRootsResponse struct {
	Certificates []string `json:"certificates"`
}

// loadRoots returns the DER roots of a get-roots response read from src, an
// HTTP(S) URL or a file.
//
// The response is saved in snapshot the first time, and read from there
// afterwards: every zip of a run, and every resumed run, then uses the same
// roots, and the run can be reproduced later.
func loadRoots(ctx context.Context, src, snapshot string) ([][]byte, error) {
	fetched := false
	body, err := os.ReadFile(snapshot)
	switch {
	case err == nil:
		log.Printf("roots: using the snapshot %s, not %s", snapshot, src)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	default:
		fetched = true
		if isURL(src) {
			body, err = httpGet(ctx, http.DefaultClient, src, "")
		} else {
			body, err = os.ReadFile(src)
		}
		if err != nil {
			return nil, fmt.Errorf("roots from %s: %w", src, err)
		}
	}

	var resp getRootsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("roots from %s: %w", src, err)
	}
	if len(resp.Certificates) == 0 {
		return nil, fmt.Errorf("roots from %s: no certificates", src)
	}
	ders := make([][]byte, 0, len(resp.Certificates))
	for i, c := range resp.Certificates {
		der, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			return nil, fmt.Errorf("roots from %s: certificate %d: %w", src, i, err)
		}
		ders = append(ders, der)
	}

	if fetched {
		if err := os.MkdirAll(filepath.Dir(snapshot), 0o755); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(snapshot, body); err != nil {
			return nil, err
		}
	}
	return ders, nil
}
