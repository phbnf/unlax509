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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// quickThrottle makes throttles slow down on the scale of a test: pauses
// start at pause.
func quickThrottle(t *testing.T, pause time.Duration) {
	t.Helper()
	oldMin, oldRecover, oldGiveUp := minPause, recoverEvery, giveUpAfter
	minPause, recoverEvery = pause, 10*pause
	t.Cleanup(func() { minPause, recoverEvery, giveUpAfter = oldMin, oldRecover, oldGiveUp })
}

// get fetches url through the throttle, and returns the status and the body.
func get(t *throttle, url string) (int, string, error) {
	resp, err := t.client().Get(url)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// TestThrottleBacksOff checks that a log that refuses requests for a while
// gets few of them in the meantime, and that every request is answered in
// the end.
func TestThrottleBacksOff(t *testing.T) {
	const pause = 50 * time.Millisecond
	quickThrottle(t, pause)
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusConflict, http.StatusRequestTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var refused, served atomic.Int64
			open := time.Now().Add(8 * pause)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if time.Now().Before(open) {
					refused.Add(1)
					http.Error(w, "slow down", status)
					return
				}
				served.Add(1)
				fmt.Fprint(w, "entries")
			}))
			defer srv.Close()
			const callers = 8
			th := newThrottle(callers, 2000)

			var wg sync.WaitGroup
			errs := make(chan error, callers)
			for range callers {
				wg.Go(func() {
					if code, body, err := get(th, srv.URL); err != nil || code != http.StatusOK || body != "entries" {
						errs <- fmt.Errorf("get() = %d, %q, %v, want 200 and the entries", code, body, err)
					}
				})
			}
			wg.Wait()
			close(errs)

			for err := range errs {
				t.Error(err)
			}
			if got := served.Load(); got != callers {
				t.Errorf("the log served %d requests, want %d", got, callers)
			}
			// The 8 requests that were in flight when the log first refused,
			// then one after 1, 2 and 4 pauses: the log opens after 8.
			if got := refused.Load(); got < callers || got > callers+4 {
				t.Errorf("the log refused %d requests, want between %d and %d: a request per pause, and pauses that double", got, callers, callers+4)
			}
			// It asked several times, a request at a time: the rate halved
			// each time.
			if got := th.slowDowns.Load(); got < 2 || got > 5 {
				t.Errorf("the throttle slowed down %d times, want between 2 and 5", got)
			}
			if th.rate >= 2000/2 || th.rate < minRate {
				t.Errorf("rate = %.0f entries per second, want less than half the target, and at least %d", th.rate, minRate)
			}
		})
	}
}

func TestThrottleHonoursRetryAfter(t *testing.T) {
	quickThrottle(t, time.Millisecond)
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, "entries")
	}))
	defer srv.Close()
	th := newThrottle(4, 0)
	start := time.Now()

	code, _, err := get(th, srv.URL)

	if err != nil || code != http.StatusOK {
		t.Fatalf("get() = %d, %v, want 200", code, err)
	}
	// Not the pause of a millisecond that is the default here.
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Errorf("answered after %s, want the second the log asked for", elapsed)
	}
	if got := requests.Load(); got != 2 {
		t.Errorf("%d requests, want 2", got)
	}
}

func TestThrottleGivesUp(t *testing.T) {
	quickThrottle(t, 10*time.Millisecond)
	giveUpAfter = 150 * time.Millisecond
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	th := newThrottle(1, 0)

	_, _, err := get(th, srv.URL)

	if err == nil || !strings.Contains(err.Error(), "giving up") || !strings.Contains(err.Error(), "503") {
		t.Fatalf("get() err = %v, want it to give up on the 503", err)
	}
	// Pauses of 10, 20, 40 and 80 ms, then one of 160 ms that ends after
	// the deadline.
	if got := requests.Load(); got < 3 || got > 7 {
		t.Errorf("%d requests, want between 3 and 7", got)
	}
	// The log is not asked again.
	before := requests.Load()
	if _, _, err := get(th, srv.URL); err == nil || !strings.Contains(err.Error(), "giving up") {
		t.Errorf("second get() err = %v, want the error of the first", err)
	}
	if got := requests.Load() - before; got != 0 {
		t.Errorf("%d requests after giving up, want 0", got)
	}
}

func TestFinal(t *testing.T) {
	for status, want := range map[int]bool{
		200: true, 301: true, 400: true, 401: true, 403: true, 404: true, 410: true,
		408: false, 409: false, 421: false, 429: false, 500: false, 502: false, 503: false, 504: false, 520: false,
	} {
		if got := final(status); got != want {
			t.Errorf("final(%d) = %v, want %v", status, got, want)
		}
	}
}

// TestThrottleReturnsOtherAnswers checks that what is not a request to slow
// down is not sent again.
func TestThrottleReturnsOtherAnswers(t *testing.T) {
	quickThrottle(t, 10*time.Millisecond)
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusBadRequest} {
		var requests atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			http.Error(w, "no", status)
		}))
		th := newThrottle(1, 2000)

		code, _, err := get(th, srv.URL)

		if err != nil || code != status || requests.Load() != 1 {
			t.Errorf("get() = %d, %v after %d requests, want %d after 1", code, err, requests.Load(), status)
		}
		if th.slowDowns.Load() != 0 || th.rate != 2000 {
			t.Errorf("after a %d, the throttle slowed down %d times, to %.0f entries per second, want no change", status, th.slowDowns.Load(), th.rate)
		}
		srv.Close()
	}
}

func TestThrottleSlowsDownWhenLogDoesNotAnswer(t *testing.T) {
	quickThrottle(t, 10*time.Millisecond)
	oldTimeout := attemptTimeout
	attemptTimeout = 100 * time.Millisecond
	t.Cleanup(func() { attemptTimeout = oldTimeout })
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			// Longer than an attempt can take.
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
			return
		}
		fmt.Fprint(w, "entries")
	}))
	defer srv.Close()
	th := newThrottle(1, 2000)

	code, body, err := get(th, srv.URL)

	if err != nil || code != http.StatusOK || body != "entries" {
		t.Fatalf("get() = %d, %q, %v, want 200 and the entries", code, body, err)
	}
	if th.slowDowns.Load() != 1 || th.rate != 1000 {
		t.Errorf("the throttle slowed down %d times, to %.0f entries per second, want once, to 1000", th.slowDowns.Load(), th.rate)
	}
}

func TestThrottleLimitsRate(t *testing.T) {
	// 10 tiles a second.
	th := newThrottle(4, 10*entriesPerTile)
	start := time.Now()

	// The first tile is free: the entries are paid for after they are read.
	for range 6 {
		if err := th.pay(context.Background(), entriesPerTile); err != nil {
			t.Fatal(err)
		}
	}

	if elapsed := time.Since(start); elapsed < 450*time.Millisecond {
		t.Errorf("read 6 tiles in %s, want at least half a second", elapsed)
	}

	// Without a limit, nothing waits.
	start = time.Now()
	unlimited := newThrottle(4, 0)
	for range 100 {
		if err := unlimited.pay(context.Background(), entriesPerTile); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("read 100 tiles without a limit in %s, want no wait", elapsed)
	}
}

func TestThrottleRate(t *testing.T) {
	quickThrottle(t, 5*time.Millisecond)
	th := newThrottle(8, 2000)
	inFlight := time.Now()
	time.Sleep(time.Millisecond)

	th.slowDown(time.Now(), 0, "test")
	if th.rate != 1000 {
		t.Errorf("rate after the log asked to slow down = %.0f, want 1000", th.rate)
	}
	// A request that was in flight then gets the same answer.
	th.slowDown(inFlight, 0, "test")
	if th.rate != 1000 || th.slowDowns.Load() != 1 {
		t.Errorf("rate after the answer to a request in flight = %.0f, want 1000 still", th.rate)
	}
	time.Sleep(time.Millisecond)
	for range 10 {
		th.slowDown(time.Now(), 0, "test")
		time.Sleep(time.Millisecond)
	}
	if th.rate != minRate {
		t.Errorf("rate after the log asked many times = %.0f, want the minimum, %d", th.rate, minRate)
	}
	if th.step != maxPause && th.step != 5*time.Millisecond<<11 {
		t.Errorf("next pause = %s, want it doubled 11 times", th.step)
	}

	// The rate comes back a tenth of the target at a time, once the log has
	// answered for a while.
	th.succeeded()
	if th.rate != minRate {
		t.Errorf("rate right after the log asked = %.0f, want the minimum still", th.rate)
	}
	time.Sleep(recoverEvery)
	th.succeeded()
	th.succeeded()
	if th.rate != minRate+200 || th.step != minPause {
		t.Errorf("rate, next pause after the log answered = %.0f, %s, want %d, %s", th.rate, th.step, minRate+200, minPause)
	}
	for range 12 {
		time.Sleep(recoverEvery)
		th.succeeded()
	}
	if th.rate != 2000 {
		t.Errorf("rate after the log answered for long = %.0f, want the target, 2000", th.rate)
	}
}
