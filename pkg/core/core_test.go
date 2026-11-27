/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/hsm"
	"github.com/ValentinLiu0/anyca/pkg/store"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		Store: config.StoreConfig{Path: filepath.Join(t.TempDir(), "store.db")},
		HTTP:  config.HTTPConfig{Address: "127.0.0.1", Port: 8080},
		HSMProviders: []config.HSMProvider{
			{Name: "test", Library: "/nonexistent/libtest.so"},
		},
		CRLPublicPath:      filepath.Join(t.TempDir(), "crl"),
		CACertsPublishPath: filepath.Join(t.TempDir(), "cacerts"),
	}
}

func TestNewHSMManagerMapsProviders(t *testing.T) {
	cfg := &config.Config{HSMProviders: []config.HSMProvider{
		{Name: "one", Library: "/lib/one.so", Model: "Model A", Serial: "s1"},
	}}
	manager := NewHSMManager(cfg)
	defer manager.Close()
	provider, err := manager.Provider("one")
	if err != nil {
		t.Fatalf("Provider: %v", err)
	}
	if provider.Library != "/lib/one.so" || provider.Model != "Model A" || provider.Serial != "s1" {
		t.Errorf("provider = %+v", provider)
	}

	empty := NewHSMManager(nil)
	defer empty.Close()
	if _, err := empty.Provider("one"); err == nil {
		t.Error("nil configuration resolved a provider")
	}
}

func testCAConfigFor(name string) *store.CAConfig {
	return &store.CAConfig{
		Name:                  name,
		HSMProvider:           "unknown",
		TokenLabel:            "token",
		PIN:                   "1234",
		KeyLabel:              "key",
		CACert:                []byte{1},
		OCSPSignerTokenLabel:  "token",
		OCSPSignerPIN:         "1234",
		OCSPSignerKeyLabel:    "ocsp",
		OCSPSignerCert:        []byte{2},
		OCSPResponderEndpoint: name,
	}
}

func TestOpenEmpty(t *testing.T) {
	cfg := testConfig(t)
	runtime, err := Open(cfg, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = runtime.Close() }()

	if got := runtime.CACount(); got != 0 {
		t.Errorf("CACount = %d", got)
	}
	if cas := runtime.CAs(); len(cas) != 0 {
		t.Errorf("CAs = %v", cas)
	}
	if runtime.CAAt(0) != nil || runtime.CAAt(-1) != nil {
		t.Error("CAAt returned a CA")
	}
	if runtime.CAByName("missing") != nil || runtime.CAByEndpoint("missing") != nil {
		t.Error("lookups returned a CA")
	}
	if runtime.CAByName("") != nil || runtime.CAByEndpoint("") != nil {
		t.Error("empty lookup returned a CA")
	}
	if runtime.CRLPublicPath() != cfg.CRLPublicPath {
		t.Errorf("CRLPublicPath = %q", runtime.CRLPublicPath())
	}
	if runtime.CACertsPublishPath() != cfg.CACertsPublishPath {
		t.Errorf("CACertsPublishPath = %q", runtime.CACertsPublishPath())
	}
	if runtime.Store() == nil {
		t.Error("Store is nil")
	}
	if err := runtime.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestOpenRejectsInvalidConfig(t *testing.T) {
	if _, err := Open(nil, Options{}); err == nil {
		t.Error("nil config accepted")
	}
	cfg := testConfig(t)
	cfg.Store.Path = ""
	if _, err := Open(cfg, Options{}); err == nil {
		t.Error("empty store path accepted")
	}
	cfg = testConfig(t)
	cfg.HSMProviders = append(cfg.HSMProviders, config.HSMProvider{Name: "test", Library: "x"})
	if _, err := Open(cfg, Options{}); err == nil {
		t.Error("duplicate provider accepted")
	}
	cfg = testConfig(t)
	cfg.HSMProviders = []config.HSMProvider{{Name: "", Library: "x"}}
	if _, err := Open(cfg, Options{}); err == nil {
		t.Error("empty provider name accepted")
	}
}

func TestRefreshSkipsUnloadableCAs(t *testing.T) {
	cfg := testConfig(t)
	runtime, err := Open(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Close() }()

	caConfig := testCAConfigFor("skipped")
	if err := runtime.Store().AddCAConfig(caConfig); err != nil {
		t.Fatal(err)
	}
	_ = runtime.CAs() // triggers a refresh
	if got := runtime.CACount(); got != 0 {
		t.Errorf("CACount after skip = %d", got)
	}

	// A known provider with an unusable library also fails to load, and a
	// malformed CA name is rejected before the HSM is touched.
	invalidName := testCAConfigFor("bad/name")
	invalidName.HSMProvider = "test"
	invalidName.OCSPResponderEndpoint = "other"
	if err := runtime.Store().AddCAConfig(invalidName); err != nil {
		t.Fatal(err)
	}
	// Accessor refreshes are debounced, so force a check between mutations.
	if err := runtime.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.CACount(); got != 0 {
		t.Errorf("CACount after invalid name = %d", got)
	}
	status := runtime.LoadStatus()
	if status.Configured != 2 || status.Loaded != 0 || status.Failed() != 2 {
		t.Errorf("LoadStatus after failures = %+v", status)
	}
	if len(status.Failures) != 2 || status.Failures[0].Err == nil {
		t.Errorf("LoadStatus failures = %+v", status.Failures)
	}

	// Deleting the configurations is picked up by the next refresh.
	if err := runtime.Store().DeleteCAConfig(caConfig.Name); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Store().DeleteCAConfig(invalidName.Name); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := runtime.CACount(); got != 0 {
		t.Errorf("CACount after delete = %d", got)
	}
	status = runtime.LoadStatus()
	if status.Configured != 0 || status.Loaded != 0 || status.Failed() != 0 {
		t.Errorf("LoadStatus after delete = %+v", status)
	}
}

func TestRefreshIfDueHonoursBackoff(t *testing.T) {
	cfg := testConfig(t)
	runtime, err := Open(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Close() }()

	if err := runtime.Store().AddCAConfig(testCAConfigFor("missing")); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Refresh(); err != nil {
		t.Fatal(err)
	}

	// Put the next retry far in the future.  A due-only refresh must not
	// touch the HSM or advance the backoff, while an explicit Refresh still
	// bypasses retryAt.
	runtime.mu.Lock()
	runtime.retryAt = time.Now().Add(time.Hour)
	before := runtime.retryDelay
	runtime.mu.Unlock()

	if err := runtime.RefreshIfDue(); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	after := runtime.retryDelay
	stillIncomplete := runtime.incomplete
	runtime.mu.Unlock()
	if after != before || !stillIncomplete {
		t.Fatalf("RefreshIfDue changed backoff: delay %v -> %v, incomplete %v",
			before, after, stillIncomplete)
	}

	if err := runtime.Refresh(); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	forced := runtime.retryDelay
	runtime.mu.Unlock()
	if forced == after {
		t.Error("Refresh no longer bypasses retryAt")
	}
}

func TestIncompleteBackoff(t *testing.T) {
	var runtime Core
	now := time.Now()
	want := refreshRetryInitial
	for step := 1; step <= 8; step++ {
		if got := runtime.noteIncompleteLocked(now); got != want {
			t.Fatalf("step %d delay = %v, want %v", step, got, want)
		}
		if !runtime.incomplete || !runtime.retryAt.After(now) {
			t.Fatalf("step %d state = incomplete %v retryAt %v", step,
				runtime.incomplete, runtime.retryAt)
		}
		want *= 2
		if want > refreshRetryMax {
			want = refreshRetryMax
		}
	}
	runtime.clearIncompleteLocked()
	if runtime.incomplete || !runtime.retryAt.IsZero() || runtime.retryDelay != 0 {
		t.Errorf("clear left incomplete=%v retryAt=%v delay=%v",
			runtime.incomplete, runtime.retryAt, runtime.retryDelay)
	}
}

// TestRefreshRetriesTerminalFailureAfterUnchangedStore checks that an
// explicit Refresh reattempts a CA that was suspended after a terminal
// failure even though the store data_version did not change.  Only
// applyCAConfigs can clear the suspension, so refreshLocked must not skip the
// reload when force is set.
func TestRefreshRetriesTerminalFailureAfterUnchangedStore(t *testing.T) {
	cfg := testConfig(t)
	runtime, err := Open(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Close() }()

	source := testCAConfigFor("terminal")
	if err := runtime.Store().AddCAConfig(source); err != nil {
		t.Fatal(err)
	}
	// The first refresh records the data_version and loads nothing because
	// the provider does not exist.  That failure is retryable, so set the
	// state a terminal failure leaves behind: no automatic retry pending.
	if err := runtime.Refresh(); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	runtime.incomplete = false
	runtime.retryAt = time.Time{}
	runtime.retryDelay = 0
	runtime.blocked = map[string]blockedCA{
		source.Name: {
			config: cloneCAConfig(*source),
			err:    fmt.Errorf("%w: rejected PIN", hsm.ErrPIN),
		},
	}
	runtime.mu.Unlock()

	// Nothing writes to the store here, so data_version is unchanged.
	if err := runtime.Refresh(); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	retryDelay := runtime.retryDelay
	incomplete := runtime.incomplete
	_, stillBlocked := runtime.blocked[source.Name]
	runtime.mu.Unlock()
	if retryDelay == 0 || !incomplete {
		t.Error("explicit Refresh did not retry the suspended CA after an unchanged data_version")
	}
	if stillBlocked {
		t.Error("explicit Refresh left the CA blocked")
	}
}

func TestPublishCRLUnmanaged(t *testing.T) {
	cfg := testConfig(t)
	runtime, err := Open(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Close() }()

	if err := runtime.PublishCRL(nil); !errors.Is(err, errNotManaged) {
		t.Errorf("nil PublishCRL error = %v", err)
	}
	if err := runtime.PublishCACertificate(nil); !errors.Is(err, errNotManaged) {
		t.Errorf("nil PublishCACertificate error = %v", err)
	}
}

func TestPrepareRevocation(t *testing.T) {
	now := time.Now().Unix()

	valid := prepareRevocation(store.Revocation{
		Serial: []byte{0x01, 0x02}, RevokedAt: now, Reason: 4,
	})
	if !valid.valid || valid.reason != 4 || valid.reasonAdjusted {
		t.Fatalf("valid record = %+v", valid)
	}

	// Values 7 and 8 are unused in the CRLReason enumeration; anything out
	// of range cannot be encoded.  The revocation itself must survive, with
	// the reason omitted.
	for _, reason := range []int{-1, 7, 8, 11} {
		prepared := prepareRevocation(store.Revocation{
			Serial: []byte{0x01}, RevokedAt: now, Reason: reason,
		})
		if !prepared.valid || prepared.reason != 0 || !prepared.reasonAdjusted {
			t.Errorf("reason %d = %+v", reason, prepared)
		}
	}

	// A serial that cannot be a certificate serial and a time the ASN.1
	// encoder cannot represent make the record unusable for a CRL.
	for _, revocation := range []store.Revocation{
		{Serial: nil, RevokedAt: now},
		{Serial: []byte{0x00}, RevokedAt: now},
		{Serial: []byte{0x01}, RevokedAt: math.MaxInt64},
	} {
		if prepared := prepareRevocation(revocation); prepared.valid {
			t.Errorf("unencodable record %+v = %+v", revocation, prepared)
		}
	}
}

func TestCertificateValidAt(t *testing.T) {
	now := time.Now()
	valid := &x509.Certificate{
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
	}
	if !certificateValidAt(valid, now) {
		t.Error("currently valid certificate reported invalid")
	}
	if certificateValidAt(nil, now) {
		t.Error("nil certificate reported valid")
	}
	if certificateValidAt(&x509.Certificate{
		NotBefore: now.Add(-2 * time.Hour),
		NotAfter:  now.Add(-time.Hour),
	}, now) {
		t.Error("expired certificate reported valid")
	}
	if certificateValidAt(&x509.Certificate{
		NotBefore: now.Add(time.Hour),
		NotAfter:  now.Add(2 * time.Hour),
	}, now) {
		t.Error("not-yet-valid certificate reported valid")
	}
	// The bounds themselves are inside the validity window.
	if !certificateValidAt(&x509.Certificate{NotBefore: now, NotAfter: now}, now) {
		t.Error("certificate at its validity bounds reported invalid")
	}
}

func TestTerminalLoadFailure(t *testing.T) {
	pinErr := fmt.Errorf("cannot log in: %w", hsm.ErrPIN)
	if !terminalLoadFailure(pinErr) {
		t.Error("a wrapped PIN error is not terminal")
	}
	if terminalLoadFailure(errors.New("token unavailable")) {
		t.Error("a generic error is terminal")
	}

	if failuresRetryable([]LoadFailure{{Name: "a", Err: pinErr}}) {
		t.Error("a list of terminal failures is retryable")
	}
	if !failuresRetryable([]LoadFailure{
		{Name: "a", Err: pinErr},
		{Name: "b", Err: errors.New("token unavailable")},
	}) {
		t.Error("a list with a retryable failure is not retryable")
	}
}

func TestCASettingsEqual(t *testing.T) {
	base := *testCAConfigFor("ca")
	changed := base
	if !caSettingsEqual(base, changed) {
		t.Fatal("identical configurations differ")
	}

	// Publishing a CRL advances CRLNumber without changing how the CA is
	// loaded, so it must not count as a configuration change.
	changed.CRLNumber = base.CRLNumber + 1
	if !caSettingsEqual(base, changed) {
		t.Error("CRL number change treated as a configuration change")
	}

	changed = base
	changed.PIN = "5678"
	if caSettingsEqual(base, changed) {
		t.Error("PIN change treated as no change")
	}
	changed = base
	changed.CACert = []byte{2}
	if caSettingsEqual(base, changed) {
		t.Error("CA certificate change treated as no change")
	}
}

func TestBlockedConfigFollowsConfiguration(t *testing.T) {
	runtime := &Core{
		logger:  slog.New(slog.DiscardHandler),
		blocked: make(map[string]blockedCA),
	}
	pinErr := fmt.Errorf("cannot log in: %w", hsm.ErrPIN)
	source := testCAConfigFor("blocked")
	runtime.blockIfTerminal(source, pinErr)
	recorded, ok := runtime.blockedConfig(source)
	if !ok || !errors.Is(recorded.err, hsm.ErrPIN) {
		t.Fatalf("blockedConfig = %+v, %v", recorded, ok)
	}

	// A CRL number bump must not trigger another login with the rejected PIN.
	bumped := *source
	bumped.CRLNumber++
	if _, ok := runtime.blockedConfig(&bumped); !ok {
		t.Error("CRL number change unblocked the CA")
	}

	// A field that participates in loading unblocks the CA on the next reload.
	changed := *source
	changed.PIN = "5678"
	if _, ok := runtime.blockedConfig(&changed); ok {
		t.Error("PIN change left the CA blocked")
	}
	if _, ok := runtime.blockedConfig(source); ok {
		t.Error("original configuration still blocked after unblocking")
	}

	// Retryable failures are never blocked, and unblock clears a block.
	retryable := testCAConfigFor("retryable")
	runtime.blockIfTerminal(retryable, errors.New("token unavailable"))
	if _, ok := runtime.blockedConfig(retryable); ok {
		t.Error("retryable failure was blocked")
	}
	runtime.blockIfTerminal(source, pinErr)
	runtime.unblock(source.Name)
	if _, ok := runtime.blockedConfig(source); ok {
		t.Error("unblock left the CA blocked")
	}
}
