/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"testing"
	"time"
)

func TestObserveCRLAttempt(t *testing.T) {
	const now = int64(2_000_000)
	interval := int64(crlRetryInterval / time.Second)
	failedAt := now - 30

	// The first failure starts an episode and schedules the first retry ten
	// minutes after the failure.
	state, exhausted := observeCRLAttempt(crlRetryState{}, 1, true, failedAt, now)
	if exhausted || state.attempts != 1 || state.retries != 1 ||
		state.retryAt != failedAt+interval {
		t.Fatalf("first failure: state=%+v exhausted=%v", state, exhausted)
	}
	// A tick that observes no new attempt must not change the schedule.
	again, exhausted := observeCRLAttempt(state, 1, true, failedAt, now+60)
	if exhausted || again != state {
		t.Fatalf("idle tick: state=%+v exhausted=%v, want %+v", again, exhausted, state)
	}
	// A runtime object with no completed attempt (for example after a
	// settings-only refresh) must not drop a pending retry.
	fresh, exhausted := observeCRLAttempt(state, 0, false, 0, now+60)
	if exhausted || fresh != state {
		t.Fatalf("fresh runtime: state=%+v exhausted=%v, want %+v", fresh, exhausted, state)
	}
	// A success ends the episode.
	reset, exhausted := observeCRLAttempt(state, 2, false, 0, now+60)
	if exhausted || reset.retries != 0 || reset.retryAt != 0 {
		t.Fatalf("success: state=%+v exhausted=%v", reset, exhausted)
	}

	// The failure of the third retry exhausts the budget.
	for attempt := uint64(2); attempt <= 4; attempt++ {
		at := failedAt + int64(attempt)*interval
		state, exhausted = observeCRLAttempt(state, attempt, true, at, at)
	}
	if !exhausted || state.retryAt != 0 || state.retries != 0 {
		t.Fatalf("budget exhaustion: state=%+v exhausted=%v", state, exhausted)
	}

	// A later failure starts a new episode.
	next, exhausted := observeCRLAttempt(state, 5, true, now+3600, now+3600)
	if exhausted || next.retries != 1 || next.retryAt != now+3600+interval {
		t.Fatalf("new episode: state=%+v exhausted=%v", next, exhausted)
	}
	// A retry whose time already passed is due at the next tick.
	late, exhausted := observeCRLAttempt(crlRetryState{}, 6, true, now-2*interval, now)
	if exhausted || late.retryAt != now {
		t.Fatalf("late retry: state=%+v exhausted=%v", late, exhausted)
	}
}

// A refresh can replace the ManagedCA, restarting its attempt counter.  The
// scheduler must not mistake the replacement's first attempt for the attempt
// it already observed just because the counters collide.
func TestObserveCRLAttemptCounterCollision(t *testing.T) {
	const now = int64(2_000_000)
	interval := int64(crlRetryInterval / time.Second)
	failedAt := now - 30
	previous := crlRetryState{
		attempts: 1,
		failedAt: failedAt,
		retries:  1,
		retryAt:  failedAt + interval,
	}

	// The replacement runtime succeeded, so the episode ends.  Zero failedAt
	// identifies the success even though the attempt counter is unchanged.
	success, exhausted := observeCRLAttempt(previous, 1, false, 0, now)
	if exhausted || success.retries != 0 || success.retryAt != 0 || success.failedAt != 0 {
		t.Fatalf("replacement success: state=%+v exhausted=%v", success, exhausted)
	}

	// The replacement runtime failed at a different time; this is a new
	// attempt even though its counter equals the one already recorded.
	failedAgainAt := now + 5
	failed := crlRetryState{attempts: 1, failedAt: failedAt, retries: 1, retryAt: failedAt + interval}
	collided, exhausted := observeCRLAttempt(failed, 1, true, failedAgainAt, failedAgainAt)
	if exhausted || collided.retries != 2 || collided.failedAt != failedAgainAt ||
		collided.retryAt != failedAgainAt+interval {
		t.Fatalf("replacement failure: state=%+v exhausted=%v", collided, exhausted)
	}
}

func TestIsCRLDue(t *testing.T) {
	const now = int64(1000000)
	cases := []struct {
		name        string
		publishedAt int64
		periodMin   uint32
		want        bool
	}{
		// Never published.
		{"never", 0, 60, true},
		// A zero period disables periodic publication.
		{"disabled now", now, 0, false},
		{"disabled old", now - 86400, 0, false},
		// Period not yet elapsed.
		{"early", now - 3599, 60, false},
		// Exactly at the period boundary.
		{"boundary", now - 3600, 60, true},
		// The clock moved backwards: publish rather than stall forever.
		{"backwards", now + 1, 60, true},
	}
	for _, test := range cases {
		if got := isCRLDue(test.publishedAt, now, test.periodMin); got != test.want {
			t.Errorf("%s: isCRLDue(%d, %d, %d) = %v, want %v",
				test.name, test.publishedAt, now, test.periodMin, got, test.want)
		}
	}
}
