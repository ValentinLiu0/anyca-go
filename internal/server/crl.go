/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/core"
)

// crlTick is how often the scheduler checks reloaded settings and due
// publications.
const crlTick = 60 * time.Second

// crlRetryInterval is the delay between retries of a failed CRL publication.
// crlMaxRetries bounds how many times such a failure is retried before the
// scheduler waits for the next regular publication period instead.
const (
	crlRetryInterval = 10 * time.Minute
	crlMaxRetries    = 3
)

// crlSchedule is the last publication time of one CA, keyed by name across
// configuration reloads.  0 means a publication is due at the next tick.
// crlNumber lets the scheduler notice a CRL published by Core during a CA
// identity change, so it does not immediately publish a duplicate.
type crlSchedule struct {
	publishedAt int64
	crlNumber   uint64
	known       bool
	seen        bool
	retry       crlRetryState
}

// crlRetryState tracks a failed CRL publication that is being retried.
// attempts and failedAt identify the ManagedCA attempt already folded into
// the state, retries counts the retries scheduled in the current failure
// episode, and retryAt is when the next retry is due (0 when no retry is
// pending).
type crlRetryState struct {
	attempts uint64
	failedAt int64
	retries  uint32
	retryAt  int64
}

// observeCRLAttempt folds the outcome of the most recent publication attempt
// into state.  A failure starts a retry episode; up to crlMaxRetries attempts
// follow at crlRetryInterval, and a success ends the episode.  The boolean
// result reports that the retry budget is exhausted, so the caller must wait
// for the next regular publication period.
func observeCRLAttempt(state crlRetryState, attempts uint64, failed bool,
	failedAt, now int64) (crlRetryState, bool) {
	// A freshly created ManagedCA has not published yet and reports no
	// outcome.  Keeping the current state avoids dropping a pending retry
	// when a settings-only refresh replaces the runtime object.
	//
	// The attempt counter restarts at zero when a refresh replaces the
	// runtime object, so equal counters do not prove that this is the same
	// attempt.  failedAt is recorded with the attempt and distinguishes the
	// outcomes: without it a failure of the replacement runtime (or a
	// success that ends the episode) would be ignored whenever its counter
	// collided with the old one.
	if attempts == 0 || (attempts == state.attempts && failedAt == state.failedAt) {
		return state, false
	}
	state.attempts = attempts
	state.failedAt = failedAt
	if !failed {
		state.retries = 0
		state.retryAt = 0
		return state, false
	}
	if state.retryAt == 0 {
		// The first failure of a new episode.
		state.retries = 0
	} else if state.retries >= crlMaxRetries {
		// Every scheduled retry failed; wait for the next period.
		state.retries = 0
		state.retryAt = 0
		return state, true
	}
	state.retries++
	state.retryAt = failedAt + int64(crlRetryInterval/time.Second)
	if state.retryAt <= now {
		// The retry is already due (for example after a long pause).
		state.retryAt = now
	}
	return state, false
}

// crlService publishes CRLs when the CA is started and then once per minute
// for every CA whose crl_publish_period_min has elapsed.
type crlService struct {
	core   *core.Core
	logger *slog.Logger

	mu        sync.Mutex
	schedules map[string]*crlSchedule
	cancel    context.CancelFunc
	running   bool
	wg        sync.WaitGroup
}

func newCRLService(runtime *core.Core, logger *slog.Logger) *crlService {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &crlService{
		core:      runtime,
		logger:    logger,
		schedules: make(map[string]*crlSchedule),
	}
}

// isCRLDue reports whether a CA is due for periodic republication.  A zero
// period disables periodic publication and is never due.
func isCRLDue(publishedAt, now int64, periodMin uint32) bool {
	if periodMin == 0 {
		return false
	}
	periodSeconds := int64(periodMin) * 60
	return publishedAt == 0 || now < publishedAt ||
		now-publishedAt >= periodSeconds
}

// Start publishes one CRL per CA when crl_publish_path is configured, then
// starts the per-minute scheduler.  The core must already be initialized.
func (s *crlService) Start() error {
	if s.core.CRLPublicPath() == "" {
		if s.core.CACount() != 0 {
			s.logger.Warn("No crl_publish_path is configured; skipping CRL generation")
		}
		return nil
	}

	// Every start-up publishes once, even without an update period.  The CA
	// snapshot is taken and the publications run outside s.mu: CAs may
	// refresh the runtime objects and PublishCRL signs and writes files, and
	// neither should block Stop or the scheduler bookkeeping.
	now := time.Now().Unix()
	for _, runtime := range s.core.CAs() {
		if runtime == nil {
			continue
		}
		if runtime.CRLPeriodMin == 0 {
			s.logger.Warn(fmt.Sprintf(
				"CA %s: crl_publish_period_min is 0; the CRL published at start-up will not be refreshed automatically",
				runtime.Name))
		}
		if err := s.core.PublishCRL(runtime); err != nil {
			s.logger.Warn(fmt.Sprintf("CA %s: initial CRL generation failed", runtime.Name),
				"error", err)
			continue
		}
		s.mu.Lock()
		schedule := s.scheduleLocked(runtime.Name)
		schedule.publishedAt = now
		schedule.crlNumber = runtime.CRLNumber()
		schedule.known = true
		attempts, _, _ := runtime.CRLAttempt()
		schedule.retry = crlRetryState{attempts: attempts}
		s.mu.Unlock()
	}
	s.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.running = true
	s.mu.Unlock()

	s.wg.Add(1)
	go s.run(ctx)
	s.logger.Info(fmt.Sprintf("CRL scheduler running every %d second(s)",
		int(crlTick/time.Second)))
	return nil
}

// Stop ends the scheduler and waits for a running publication to finish so
// the core may be released.
func (s *crlService) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	running := s.running
	s.cancel = nil
	s.running = false
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if running {
		s.wg.Wait()
	}

	s.mu.Lock()
	s.schedules = make(map[string]*crlSchedule)
	s.mu.Unlock()
}

func (s *crlService) scheduleLocked(name string) *crlSchedule {
	schedule := s.schedules[name]
	if schedule == nil {
		schedule = &crlSchedule{}
		s.schedules[name] = schedule
	}
	return schedule
}

func (s *crlService) run(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(crlTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick()
		}
	}
}

// tick reloads the CA configuration from the store, retries failed
// publications and publishes every CA whose period has elapsed.
func (s *crlService) tick() {
	now := time.Now().Unix()

	type duePublication struct {
		runtime  *core.ManagedCA
		schedule *crlSchedule
	}

	// Snapshot the CAs before taking s.mu: CAs refreshes the runtime objects
	// from the store, which can perform HSM work, and holding the scheduler
	// lock across it would block Stop and the next tick.
	runtimes := s.core.CAs()

	s.mu.Lock()
	for _, schedule := range s.schedules {
		schedule.seen = false
	}
	var due []duePublication
	for _, runtime := range runtimes {
		if runtime == nil {
			continue
		}
		schedule := s.scheduleLocked(runtime.Name)
		schedule.seen = true

		attempts, failed, failedAt := runtime.CRLAttempt()
		var exhausted bool
		schedule.retry, exhausted = observeCRLAttempt(schedule.retry, attempts, failed, failedAt, now)
		if exhausted {
			// The retry budget is spent; wait for the next regular
			// publication period instead of retrying immediately.
			schedule.publishedAt = now
			continue
		}
		if schedule.retry.retryAt != 0 {
			if now >= schedule.retry.retryAt {
				due = append(due, duePublication{runtime: runtime, schedule: schedule})
			}
			// A pending retry takes precedence over the regular period.
			continue
		}

		if !schedule.known {
			schedule.known = true
			schedule.crlNumber = runtime.CRLNumber()
			// Core publishes immediately when a CA appears or changes
			// identity.  A nonzero number means a CRL already exists.
			if schedule.crlNumber != 0 {
				schedule.publishedAt = now
			}
		} else if schedule.crlNumber != runtime.CRLNumber() {
			schedule.crlNumber = runtime.CRLNumber()
			if schedule.crlNumber != 0 {
				schedule.publishedAt = now
			} else {
				schedule.publishedAt = 0
			}
		}
		if runtime.CRLPeriodMin == 0 ||
			!isCRLDue(schedule.publishedAt, now, runtime.CRLPeriodMin) {
			continue
		}
		due = append(due, duePublication{runtime: runtime, schedule: schedule})
	}
	s.mu.Unlock()

	// Publish outside the lock: signing and file I/O must not block Stop or
	// the schedule bookkeeping.
	for _, publication := range due {
		if err := s.core.PublishCRL(publication.runtime); err != nil {
			s.logger.Error(fmt.Sprintf("CA %s: CRL publication failed", publication.runtime.Name),
				"error", err)
			// The next tick observes the failed attempt and schedules the
			// next retry (or falls back to the regular period).
			continue
		}
		s.mu.Lock()
		publication.schedule.publishedAt = now
		publication.schedule.crlNumber = publication.runtime.CRLNumber()
		publication.schedule.known = true
		attempts, _, _ := publication.runtime.CRLAttempt()
		publication.schedule.retry = crlRetryState{attempts: attempts}
		s.mu.Unlock()
	}

	s.mu.Lock()
	for name, schedule := range s.schedules {
		if !schedule.seen {
			delete(s.schedules, name)
		}
	}
	s.mu.Unlock()
}
