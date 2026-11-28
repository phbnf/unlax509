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
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// How a throttle slows down. Variables, so that tests do not wait for long.
var (
	// minPause is the first pause after a log asks to slow down, when it
	// does not say for how long. The pause doubles every time the log asks
	// again within recoverEvery, up to maxPause.
	minPause = time.Second
	maxPause = 2 * time.Minute
	// maxRetryAfter caps the Retry-After of a log.
	maxRetryAfter = time.Hour
	// recoverEvery is how long a log has to answer without asking to slow
	// down before the rate goes up again, by a tenth of the target.
	recoverEvery = time.Minute
	// attemptTimeout is how long one attempt of a request can take, body
	// included.
	attemptTimeout = 2 * time.Minute
	// giveUpAfter is how long a request is tried again for.
	giveUpAfter = 30 * time.Minute
)

// minRate is the lowest rate a throttle slows down to, in entries per second.
const minRate = 32

// throttle keeps the load on a live log down. Every request to the log goes
// through it, as the transport of the HTTP clients that read the log:
//   - A bounded number of requests are in flight.
//   - The entries read are paid for, see pay: at most a target number per
//     second.
//   - When the log asks to slow down, every request to it waits, and the rate
//     halves. The log asks with a 429 or a 5xx status, or by not answering.
//     Any other status that is not an answer to the request counts too, see
//     final: what serves a log sometimes answers with one, such as a 409,
//     for a moment. The requests that were refused are sent again, one at a
//     time at first, and the rate comes back slowly once the log answers.
type throttle struct {
	base http.RoundTripper
	// sem holds a token per request in flight.
	sem chan struct{}
	// target is the rate to read at, in entries per second. 0 is no limit.
	target float64
	// limiter is nil if there is no limit.
	limiter *rate.Limiter

	mu sync.Mutex
	// rate is the current rate, in entries per second: target, or less after
	// the log asked to slow down.
	rate float64
	// until is when the next request can be sent.
	until time.Time
	// step is the next pause, if the log does not say how long to wait.
	step time.Duration
	// lastSignal is when the log last asked to slow down, and lastRaise
	// when the rate last went up.
	lastSignal, lastRaise time.Time
	// spaced is the number of requests still to send one at a time, after
	// a pause.
	spaced int
	// dead is set when a request was given up on: the log is not read
	// any more.
	dead error

	requests  atomic.Int64
	bytes     atomic.Int64
	slowDowns atomic.Int64
}

func newThrottle(inFlight int, entriesPerSecond float64) *throttle {
	base := http.DefaultTransport.(*http.Transport).Clone()
	// Keep one connection per request in flight, instead of two in all.
	base.MaxIdleConnsPerHost = inFlight
	t := &throttle{
		base:   base,
		sem:    make(chan struct{}, inFlight),
		target: entriesPerSecond,
		rate:   entriesPerSecond,
		step:   minPause,
	}
	if entriesPerSecond > 0 {
		// A burst of one data tile: entries are paid for a tile at a time
		// at most.
		t.limiter = rate.NewLimiter(rate.Limit(entriesPerSecond), entriesPerTile)
	}
	return t
}

// client returns an HTTP client that sends its requests through the throttle.
// It has no timeout of its own: a request waits for as long as the log asks.
func (t *throttle) client() *http.Client {
	return &http.Client{Transport: t}
}

// pay waits until n more entries can be read from the log, at its current
// rate. It is called after the entries are read: the log decides how many
// entries a request returns.
func (t *throttle) pay(ctx context.Context, n int) error {
	if t.limiter == nil {
		return nil
	}
	return t.limiter.WaitN(ctx, min(n, t.limiter.Burst()))
}

// gate waits until a request can be sent.
func (t *throttle) gate(ctx context.Context) error {
	for {
		t.mu.Lock()
		if t.dead != nil {
			t.mu.Unlock()
			return t.dead
		}
		wait := time.Until(t.until)
		if wait <= 0 {
			if t.spaced > 0 {
				// After a pause, requests resume one at a time.
				t.spaced--
				t.until = time.Now().Add(minPause)
			}
			t.mu.Unlock()
			return nil
		}
		t.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// slowDown records that the log asked to slow down, in answer to a request
// sent at sent: with retryAfter if it is not 0, and because of why.
func (t *throttle) slowDown(sent time.Time, retryAfter time.Duration, why string) {
	retryAfter = min(retryAfter, maxRetryAfter)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	pause := retryAfter
	// Requests that were in flight when the log first asked get the same
	// answer: they only count once.
	if sent.After(t.lastSignal) {
		t.lastSignal = now
		if pause == 0 {
			pause = t.step
		}
		t.step = min(2*t.step, maxPause)
		t.spaced = 2 * cap(t.sem)
		t.slowDowns.Add(1)
		if t.limiter != nil {
			t.rate = max(t.rate/2, minRate)
			t.limiter.SetLimit(rate.Limit(t.rate))
			log.Printf("the log asks to slow down (%s): waiting %s, then reading %.0f entries per second at most", why, pause.Round(time.Millisecond), t.rate)
		} else {
			log.Printf("the log asks to slow down (%s): waiting %s", why, pause.Round(time.Millisecond))
		}
	}
	if u := now.Add(pause); u.After(t.until) {
		t.until = u
	}
}

// succeeded records that the log answered a request.
func (t *throttle) succeeded() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if now.Sub(t.lastSignal) < recoverEvery {
		return
	}
	t.step = minPause
	if t.limiter != nil && t.rate < t.target && now.Sub(t.lastRaise) >= recoverEvery {
		t.lastRaise = now
		t.rate = min(t.target, t.rate+t.target/10)
		t.limiter.SetLimit(rate.Limit(t.rate))
		log.Printf("the log answers: reading %.0f entries per second at most", t.rate)
	}
}

// retryAfter returns the wait a response asks for with Retry-After, or 0.
func retryAfter(resp *http.Response) time.Duration {
	h := resp.Header.Get("Retry-After")
	if h == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(h); err == nil {
		return max(time.Duration(seconds)*time.Second, 0)
	}
	if at, err := http.ParseTime(h); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

// final tells whether a status is an answer to the request, which asking
// again would not change: the entries or the tile, a redirect, or a refusal
// of the request itself, such as a tile the log does not have.
func final(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return true
	}
	return status < 400
}

// bodyStart returns the first bytes of the body of a response, on one line,
// to tell what an unexpected status is about.
func bodyStart(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 160))
	return strings.Join(strings.Fields(string(b)), " ")
}

// RoundTrip sends a GET request, and sends it again for as long as the log
// asks to slow down, up to giveUpAfter. The response has its whole body.
func (t *throttle) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.Body != nil {
		return nil, fmt.Errorf("%s %s: only GET requests go through a throttle", req.Method, req.URL)
	}
	ctx := req.Context()
	first := time.Now()
	for {
		resp, sent, err := t.attempt(ctx, req)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && final(resp.StatusCode) {
			if resp.StatusCode == http.StatusOK {
				t.succeeded()
			}
			return resp, nil
		}
		if sent.IsZero() {
			// Not sent: the log is not read any more.
			return nil, err
		}
		why, wait := "", time.Duration(0)
		if err != nil {
			why = err.Error()
		} else {
			why, wait = resp.Status, retryAfter(resp)
			if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				// Not a status logs are known to use: keep what it says.
				why += ": " + bodyStart(resp)
			}
		}
		t.slowDown(sent, wait, why)
		if time.Since(first) > giveUpAfter {
			err := fmt.Errorf("GET %s: giving up after %s: %s", req.URL, time.Since(first).Round(time.Second), why)
			t.mu.Lock()
			t.dead = err
			t.mu.Unlock()
			return nil, err
		}
	}
}

// attempt sends req once, and reads the body of the response. It returns
// when the request was sent: the zero time if it was not.
func (t *throttle) attempt(ctx context.Context, req *http.Request) (resp *http.Response, sent time.Time, err error) {
	select {
	case t.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, time.Time{}, ctx.Err()
	}
	defer func() { <-t.sem }()
	if err := t.gate(ctx); err != nil {
		return nil, time.Time{}, err
	}
	sent = time.Now()
	actx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	resp, err = t.base.RoundTrip(req.Clone(actx))
	if err != nil {
		return nil, sent, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, sent, fmt.Errorf("GET %s: %w", req.URL, err)
	}
	t.requests.Add(1)
	t.bytes.Add(int64(len(body)))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, sent, nil
}
