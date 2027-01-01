//go:build go1.25

package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// These tests run on synctest's fake clock: waits are exact and take no time.

func TestPollBacksOffAfterFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		unavailable := errors.New("unavailable")
		results := []error{unavailable, unavailable, unavailable, unavailable, nil, nil, unavailable, nil}
		want := []time.Duration{
			0,
			1 * time.Second,  // +1s
			3 * time.Second,  // +2s
			7 * time.Second,  // +4s
			13 * time.Second, // +6s, capped at the interval
			19 * time.Second, // +6s, the interval, after a success
			25 * time.Second, // +6s
			26 * time.Second, // +1s, backoff was reset by the success
		}

		start := time.Now()
		var calls []time.Duration
		poll(ctx, 6*time.Second, func() error {
			calls = append(calls, time.Since(start))
			if len(calls) == len(results) {
				cancel()
			}
			return results[len(calls)-1]
		})

		if !slices.Equal(calls, want) {
			t.Errorf("poll() refreshed at %v, want %v", calls, want)
		}
	})
}

func TestPollStopsWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()

		start := time.Now()
		poll(ctx, time.Hour, func() error { return nil })

		if got := time.Since(start); got != 90*time.Second {
			t.Errorf("poll() returned after %s, want 90s", got)
		}
	})
}
