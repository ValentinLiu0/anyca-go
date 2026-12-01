/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package core owns the process-wide runtime state of AnyCA: the store, the
// HSM manager, and one runtime object per CA configuration.  It is a library;
// the CLI and the server are thin programs on top of it.
//
// Unlike the C implementation there is no global core instance or session
// API: every Core is independent, lookups refresh the CA configuration from
// the store when data_version changes, and runtime objects stay valid for
// callers that already hold them even if a reload replaces the list.
package core

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/crl"
	"github.com/ValentinLiu0/anyca/pkg/fileutil"
	"github.com/ValentinLiu0/anyca/pkg/hsm"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// DefaultCRLPeriodMin is the CRL nextUpdate period used when a CA does not
// configure one.
const DefaultCRLPeriodMin = 7 * 24 * 60

// Key/certificate consistency challenge.  The CLI uses a different string so
// a signature observed from one path cannot be replayed against the other.
const startupChallenge = "AnyCA startup key/certificate consistency check"

// ManagedCA is one loaded CA with its runtime tokens and settings.  It is
// returned by Core accessors and remains usable while the Core is open.
type ManagedCA struct {
	Name string

	CA *ca.CA

	HSMProvider string
	TokenLabel  string
	KeyLabel    string
	pin         string

	OCSPSignerHSMProvider string
	OCSPSignerTokenLabel  string
	OCSPSignerKeyLabel    string
	ocspSignerPIN         string

	CRLPeriodMin          uint32
	OCSPUpdatePeriodMin   uint32
	OCSPResponderEndpoint string

	StoreID int64

	token     *hsm.Token
	ocspToken *hsm.Token
	crlNumber atomic.Uint64

	// The following fields describe the most recent completed CRL
	// publication attempt, whatever triggered it.  The server scheduler uses
	// them to retry a failed publication without waiting for the next
	// publication period, including failures of the immediate publication
	// after a CA identity change.
	crlAttempts atomic.Uint64
	crlFailed   atomic.Bool
	crlFailedAt atomic.Int64
}

// Token returns the HSM token holding the CA private key.
func (m *ManagedCA) Token() *hsm.Token { return m.token }

// OCSPSignerToken returns the HSM token holding the OCSP signing key.
func (m *ManagedCA) OCSPSignerToken() *hsm.Token { return m.ocspToken }

// CRLNumber returns the last CRL number recorded by this process after a
// publication.  The authoritative value is in the store.
func (m *ManagedCA) CRLNumber() uint64 { return m.crlNumber.Load() }

// CRLAttempt reports the total number of completed CRL publication attempts,
// whether the most recent one failed, and when it failed (Unix seconds, zero
// after a success).  Publication attempts made by Core itself, including the
// immediate publication after a CA identity change, update this state.
func (m *ManagedCA) CRLAttempt() (attempts uint64, failed bool, failedAt int64) {
	if m == nil {
		return 0, false, 0
	}
	return m.crlAttempts.Load(), m.crlFailed.Load(), m.crlFailedAt.Load()
}

// LoadFailure describes one CA configuration that could not be loaded during
// Open or Refresh.  A previous runtime may still be serving the CA when it
// was already loaded before the failed reload.
type LoadFailure struct {
	Name string
	Err  error
}

// LoadStatus reports how much of the stored CA configuration the Core is
// currently serving.  Failures is non-empty when the CA list is partial.
type LoadStatus struct {
	Configured int
	Loaded     int
	Failures   []LoadFailure
}

// Failed returns the number of configurations that could not be loaded.
func (s LoadStatus) Failed() int { return len(s.Failures) }

// Core is an initialized AnyCA runtime.
type Core struct {
	cfg    *config.Config
	store  *store.Store
	hsm    *hsm.Manager
	logger *slog.Logger

	mu         sync.Mutex
	refreshMu  sync.Mutex
	lastCheck  time.Time
	cas        []*ManagedCA
	closed     bool
	loadStatus LoadStatus

	dataVersion      uint64
	dataVersionValid bool
	// incomplete marks a data version whose CA list was only partially
	// loaded.  The failing configurations are retried with exponential
	// backoff instead of on every accessor call.
	incomplete bool
	retryAt    time.Time
	retryDelay time.Duration

	// blocked holds CA configurations that failed with an error retrying
	// cannot fix, such as a rejected PIN.  Retrying a rejected login can
	// lock the token, so the CA is only tried again after its configuration
	// changes or an explicit Refresh.
	blocked map[string]blockedCA

	crlPublishPath     string
	cacertsPublishPath string
}

// blockedCA records one CA configuration whose load failed with a terminal
// error.  A copy of the configuration is kept so a later change is noticed.
type blockedCA struct {
	config store.CAConfig
	err    error
}

// Options controls optional Core behavior.
type Options struct {
	// Logger receives skipped-CA and publication diagnostics.  A nil logger
	// discards them.
	Logger *slog.Logger
}

// NewHSMManager creates the PKCS #11 manager for cfg.  It maps the
// configuration entries to hsm.Provider, keeping pkg/hsm independent of the
// configuration schema.
func NewHSMManager(cfg *config.Config) *hsm.Manager {
	if cfg == nil {
		return hsm.NewManager(nil)
	}
	providers := make([]hsm.Provider, len(cfg.HSMProviders))
	for i, provider := range cfg.HSMProviders {
		providers[i] = hsm.Provider{
			Name:    provider.Name,
			Library: provider.Library,
			Model:   provider.Model,
			Serial:  provider.Serial,
		}
	}
	return hsm.NewManager(providers)
}

// Open initializes the core from cfg: it opens the store, reads the CA
// configuration snapshot and loads every valid CA.  CAs that fail validation
// are logged and skipped; Open only fails when the global setup fails, in
// which case no state is kept.
func Open(cfg *config.Config, options Options) (*Core, error) {
	if cfg == nil {
		return nil, errors.New("invalid core configuration")
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	database, err := store.Open(cfg.Store.Path)
	if err != nil {
		return nil, err
	}
	c := &Core{
		cfg:                cfg,
		store:              database,
		hsm:                NewHSMManager(cfg),
		logger:             logger,
		crlPublishPath:     cfg.CRLPublicPath,
		cacertsPublishPath: cfg.CACertsPublishPath,
		blocked:            make(map[string]blockedCA),
	}
	ok := false
	defer func() {
		if !ok {
			c.closeState()
		}
	}()

	// Read the version before the snapshot so changes made between the two
	// are noticed on the next refresh.
	version, err := database.DataVersion()
	if err != nil {
		return nil, fmt.Errorf("failed to read the store data version: %w", err)
	}
	configs, err := database.ListCAConfigs()
	if err != nil {
		return nil, fmt.Errorf("failed to load CA configurations from the store: %w", err)
	}
	complete, err := c.applyCAConfigs(configs, true)
	if err != nil {
		return nil, err
	}
	if !complete {
		if failuresRetryable(c.loadStatus.Failures) {
			delay := c.noteIncompleteLocked(time.Now())
			logger.Warn("some CA configurations failed to load and were skipped",
				"total", len(configs), "loaded", len(c.cas), "retry_in", delay)
		} else {
			logger.Error("CA configurations failed to load with an error that retrying cannot fix; automatic retries are suspended until the configuration changes",
				"failed", len(c.loadStatus.Failures), "total", len(configs))
		}
	}
	if len(c.cas) != len(configs) {
		logger.Warn("CAs failed to load", "failed", len(configs)-len(c.cas), "total", len(configs))
	}
	c.dataVersion = version
	c.dataVersionValid = true
	c.lastCheck = time.Now()
	ok = true
	return c, nil
}

// Close releases the store and HSM state.  It is safe to call once; later
// calls are no-ops.
func (c *Core) Close() error {
	if c == nil {
		return nil
	}
	// Serialize Close with refreshes, which open HSM tokens and may publish
	// files while applyCAConfigs runs outside c.mu.
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.closeState()
	return nil
}

func (c *Core) closeState() {
	c.mu.Lock()
	c.cas = nil
	c.blocked = nil
	c.mu.Unlock()
	if c.hsm != nil {
		c.hsm.Close()
	}
	if c.store != nil {
		_ = c.store.Close()
	}
}

func validateConfig(cfg *config.Config) error {
	if cfg.Store.Path == "" {
		return errors.New("store path is not set")
	}
	seen := make(map[string]bool, len(cfg.HSMProviders))
	for i := range cfg.HSMProviders {
		provider := &cfg.HSMProviders[i]
		if provider.Name == "" || provider.Library == "" {
			return fmt.Errorf("HSM provider %d has an empty name or library", i)
		}
		if seen[provider.Name] {
			return fmt.Errorf("duplicate HSM provider name %q", provider.Name)
		}
		seen[provider.Name] = true
	}
	return nil
}

// Refresh reloads the CA configuration when another connection changed the
// store.  Unchanged CAs keep their runtime objects and token handles; changed
// CAs are rebuilt, and a failed rebuild keeps the previous runtime.  A failed
// refresh leaves the current state in use.
func (c *Core) Refresh() error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	// An explicit refresh is an operator request to try every configuration
	// again, including CAs whose previous failure was terminal.
	c.clearBlocked()
	return c.refreshLocked(true)
}

// RefreshIfDue reloads the CA configuration like Refresh but respects the
// partial-load retry delay.  Periodic callers (the HTTP server) use it so a
// CA that keeps failing is retried on the backoff instead of on every tick.
// A store data_version change is still picked up immediately.
func (c *Core) RefreshIfDue() error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	return c.refreshLocked(false)
}

// refreshCheckInterval bounds how often accessors probe the store for a new
// data_version.  Explicit Refresh calls are never throttled.
const refreshCheckInterval = time.Second

const (
	// refreshRetryInitial and refreshRetryMax bound the backoff for a CA
	// list that was loaded only partially.  Accessor calls between retries
	// keep serving the previous runtime objects.
	refreshRetryInitial = 2 * time.Second
	refreshRetryMax     = time.Minute
)

// refreshCached is Refresh with a short debounce.  OCSP requests look up a CA
// on every transaction; without the debounce each lookup would run a SQLite
// query for data_version.  A CLI change is still visible within one second.
func (c *Core) refreshCached() error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	if !c.lastCheck.IsZero() && time.Since(c.lastCheck) < refreshCheckInterval {
		return nil
	}
	return c.refreshLocked(false)
}

// refreshLocked probes the store and reloads the CA list.  The caller holds
// refreshMu.  force bypasses the partial-load retry delay, as requested by an
// explicit Refresh.
func (c *Core) refreshLocked(force bool) error {
	version, err := c.store.DataVersion()
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("core is closed")
	}
	// An explicit refresh (force) must reload even when data_version is
	// unchanged: it is an operator request to retry configurations that were
	// suspended after a terminal failure, and only applyCAConfigs can do that.
	if !force && c.dataVersionValid && version == c.dataVersion {
		if !c.incomplete {
			c.mu.Unlock()
			c.lastCheck = time.Now()
			return nil
		}
		if time.Now().Before(c.retryAt) {
			c.mu.Unlock()
			c.lastCheck = time.Now()
			return nil
		}
	}
	c.mu.Unlock()

	configs, err := c.store.ListCAConfigs()
	if err != nil {
		return fmt.Errorf("failed to reload CA configurations from the store: %w", err)
	}
	complete, err := c.applyCAConfigs(configs, false)
	if err != nil {
		return err
	}
	now := time.Now()
	c.mu.Lock()
	// Record the version even for a partial load: the failing CAs are
	// retried on a backoff, while the successfully loaded ones stay active
	// and further accessor calls do not trigger a full reload.
	c.dataVersion = version
	c.dataVersionValid = true
	var retryIn time.Duration
	terminal := false
	if complete {
		c.clearIncompleteLocked()
	} else if failuresRetryable(c.loadStatus.Failures) {
		retryIn = c.noteIncompleteLocked(now)
	} else {
		// Retrying a rejected PIN can lock the token.  Stop the automatic
		// retries until the configuration changes or Refresh is called.
		c.clearIncompleteLocked()
		terminal = true
	}
	count := len(c.cas)
	c.mu.Unlock()
	c.lastCheck = now
	if !complete {
		if terminal {
			c.logger.Error("CA configurations failed to load with an error that retrying cannot fix; automatic retries are suspended",
				"cas", count)
		} else {
			c.logger.Warn("some CA configurations failed to load; retrying",
				"cas", count, "retry_in", retryIn)
		}
		return nil
	}
	c.logger.Info("reloaded CA configuration from the store", "cas", count)
	return nil
}

// noteIncompleteLocked records a partial load and schedules the next retry,
// doubling the delay up to refreshRetryMax.  The returned delay is the time
// until that retry.  The caller holds c.mu.
func (c *Core) noteIncompleteLocked(now time.Time) time.Duration {
	delay := c.retryDelay
	if delay <= 0 {
		delay = refreshRetryInitial
	}
	c.incomplete = true
	c.retryAt = now.Add(delay)
	c.retryDelay = delay * 2
	if c.retryDelay > refreshRetryMax {
		c.retryDelay = refreshRetryMax
	}
	return delay
}

// clearIncompleteLocked resets the partial-load state after a complete
// reload.  The caller holds c.mu.
func (c *Core) clearIncompleteLocked() {
	c.incomplete = false
	c.retryAt = time.Time{}
	c.retryDelay = 0
}

// applyCAConfigs replaces the runtime CA list with the store records.  It
// returns whether every configuration loaded successfully and an error only
// when the refresh cannot be attempted at all.  initial suppresses CRL
// publication: the server publishes the first CRL explicitly after startup,
// while a refresh caused by a certificate or key change publishes the new
// CRL immediately.
func (c *Core) applyCAConfigs(configs []store.CAConfig, initial bool) (bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false, errors.New("core is closed")
	}
	previousCAs := append([]*ManagedCA(nil), c.cas...)
	c.mu.Unlock()

	findPrevious := func(name string) *ManagedCA {
		for _, runtime := range previousCAs {
			if runtime.Name == name {
				return runtime
			}
		}
		return nil
	}

	failures := make([]LoadFailure, 0)
	next := make([]*ManagedCA, 0, len(configs))
	crlNumbers := make(map[*ManagedCA]uint64, len(configs))
	crlCandidates := make([]*ManagedCA, 0)
	for i := range configs {
		source := &configs[i]
		previous := findPrevious(source.Name)
		if previous != nil && settingsEqual(previous, source) {
			crlNumbers[previous] = source.CRLNumber
			next = append(next, previous)
			continue
		}
		if blocked, ok := c.blockedConfig(source); ok {
			// This configuration already failed with an error retrying
			// cannot fix.  Report it without attempting another login.
			failures = append(failures, LoadFailure{Name: source.Name, Err: blocked.err})
			if previous != nil {
				next = append(next, previous)
			}
			continue
		}
		certificateChanged := previous == nil ||
			!bytes.Equal(previous.CA.CertificateDER(), source.CACert)

		runtime, err := c.createCA(source)
		if err != nil {
			c.blockIfTerminal(source, err)
			failures = append(failures, LoadFailure{Name: source.Name, Err: err})
			if previous != nil {
				c.logger.Warn("CA failed to reload; keeping the previous configuration",
					"ca", source.Name, "error", err)
				next = append(next, previous)
			} else {
				c.logger.Warn("skipping CA", "ca", source.Name, "error", err)
			}
			continue
		}
		c.unblock(source.Name)
		next = append(next, runtime)
		if certificateChanged && c.cacertsPublishPath != "" {
			if err := c.publishCACertificatePath(runtime); err != nil {
				c.logger.Warn("CA certificate publication failed", "ca", runtime.Name, "error", err)
			}
		}
		if certificateChanged && !initial && c.crlPublishPath != "" {
			crlCandidates = append(crlCandidates, runtime)
		}
	}

	// Refreshes are serialized by refreshMu and Close takes it too, so the
	// list cannot change between the snapshot above and this swap.
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false, errors.New("core is closed")
	}
	for runtime, number := range crlNumbers {
		runtime.crlNumber.Store(number)
	}
	c.cas = next
	c.loadStatus = LoadStatus{
		Configured: len(configs),
		Loaded:     len(next),
		Failures:   append([]LoadFailure(nil), failures...),
	}
	c.mu.Unlock()

	// A CA certificate or key change invalidates the currently published
	// CRL: the old file is signed by the old key, or carries the old issuer
	// name.  Publish a new CRL immediately instead of waiting for the next
	// crl_publish_period_min tick.  The server scheduler observes the new
	// CRL number and moves its publishedAt forward without republishing.
	for _, runtime := range crlCandidates {
		if err := c.PublishCRL(runtime); err != nil {
			c.logger.Warn("CRL publication after CA identity change failed",
				"ca", runtime.Name, "error", err)
		}
	}
	return len(failures) == 0, nil
}

// terminalLoadFailure reports whether a CA load error cannot succeed by
// retrying.  A rejected PIN is terminal: every retry performs another login,
// and tokens that count failed attempts can lock and require an SO reset.
func terminalLoadFailure(err error) bool {
	return errors.Is(err, hsm.ErrPIN)
}

// failuresRetryable reports whether at least one load failure may succeed on
// retry.
func failuresRetryable(failures []LoadFailure) bool {
	for i := range failures {
		if !terminalLoadFailure(failures[i].Err) {
			return true
		}
	}
	return false
}

// caSettingsEqual compares the configuration fields that participate in
// loading a CA.  CRLNumber is excluded because publishing a CRL changes it
// without changing the CA configuration.
func caSettingsEqual(a, b store.CAConfig) bool {
	return a.Name == b.Name &&
		a.HSMProvider == b.HSMProvider &&
		a.TokenLabel == b.TokenLabel &&
		a.PIN == b.PIN &&
		a.KeyLabel == b.KeyLabel &&
		bytes.Equal(a.CACert, b.CACert) &&
		a.OCSPSignerHSMProvider == b.OCSPSignerHSMProvider &&
		a.OCSPSignerTokenLabel == b.OCSPSignerTokenLabel &&
		a.OCSPSignerPIN == b.OCSPSignerPIN &&
		a.OCSPSignerKeyLabel == b.OCSPSignerKeyLabel &&
		bytes.Equal(a.OCSPSignerCert, b.OCSPSignerCert) &&
		a.CRLPeriodMin == b.CRLPeriodMin &&
		a.OCSPUpdatePeriodMin == b.OCSPUpdatePeriodMin &&
		a.OCSPResponderEndpoint == b.OCSPResponderEndpoint
}

func cloneCAConfig(source store.CAConfig) store.CAConfig {
	source.CACert = append([]byte(nil), source.CACert...)
	source.OCSPSignerCert = append([]byte(nil), source.OCSPSignerCert...)
	return source
}

// blockedConfig returns the recorded terminal failure for source when its
// configuration has not changed since.  A changed configuration is unblocked
// and tried again.
func (c *Core) blockedConfig(source *store.CAConfig) (blockedCA, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	blocked, ok := c.blocked[source.Name]
	if !ok {
		return blockedCA{}, false
	}
	if !caSettingsEqual(blocked.config, *source) {
		delete(c.blocked, source.Name)
		return blockedCA{}, false
	}
	return blocked, true
}

// blockIfTerminal records a terminal load failure so later reloads skip the
// CA instead of repeating a login that can lock the token.
func (c *Core) blockIfTerminal(source *store.CAConfig, err error) {
	if !terminalLoadFailure(err) {
		return
	}
	c.mu.Lock()
	if c.blocked == nil {
		c.blocked = make(map[string]blockedCA)
	}
	_, existed := c.blocked[source.Name]
	c.blocked[source.Name] = blockedCA{config: cloneCAConfig(*source), err: err}
	c.mu.Unlock()
	if !existed {
		c.logger.Error("CA configuration failed with an error that retrying cannot fix; automatic reloads of this CA are suspended until its configuration changes",
			"ca", source.Name, "error", err)
	}
}

func (c *Core) unblock(name string) {
	c.mu.Lock()
	delete(c.blocked, name)
	c.mu.Unlock()
}

func (c *Core) clearBlocked() {
	c.mu.Lock()
	c.blocked = nil
	c.mu.Unlock()
}

// settings returns the load-relevant settings of a runtime CA in the same
// form as a store configuration.  Comparing through this representation keeps
// settingsEqual and caSettingsEqual from having to maintain two copies of the
// field list.
func (m *ManagedCA) settings() store.CAConfig {
	current := store.CAConfig{
		Name:                  m.Name,
		HSMProvider:           m.HSMProvider,
		TokenLabel:            m.TokenLabel,
		PIN:                   m.pin,
		KeyLabel:              m.KeyLabel,
		OCSPSignerHSMProvider: m.OCSPSignerHSMProvider,
		OCSPSignerTokenLabel:  m.OCSPSignerTokenLabel,
		OCSPSignerPIN:         m.ocspSignerPIN,
		OCSPSignerKeyLabel:    m.OCSPSignerKeyLabel,
		CRLPeriodMin:          m.CRLPeriodMin,
		OCSPUpdatePeriodMin:   m.OCSPUpdatePeriodMin,
		OCSPResponderEndpoint: m.OCSPResponderEndpoint,
	}
	if m.CA != nil {
		current.CACert = m.CA.CertificateDER()
		current.OCSPSignerCert = m.CA.SignerCertificateDER()
	}
	return current
}

func settingsEqual(runtime *ManagedCA, source *store.CAConfig) bool {
	if runtime == nil || source == nil {
		return false
	}
	current := runtime.settings()
	return caSettingsEqual(current, *source)
}

func requiredSettingsPresent(source *store.CAConfig) bool {
	return source.Name != "" &&
		source.HSMProvider != "" &&
		source.TokenLabel != "" &&
		source.PIN != "" &&
		source.KeyLabel != "" &&
		source.OCSPSignerTokenLabel != "" &&
		source.OCSPSignerPIN != "" &&
		source.OCSPSignerKeyLabel != "" &&
		source.OCSPResponderEndpoint != "" &&
		len(source.CACert) != 0 &&
		len(source.OCSPSignerCert) != 0
}

func (c *Core) providerExists(name string) bool {
	return c.cfg.FindHSMProvider(name) != nil
}

func (c *Core) validateCAConfig(source *store.CAConfig) error {
	if !ca.NameIsValid(source.Name) {
		return fmt.Errorf("CA name is not valid: %q", source.Name)
	}
	if !requiredSettingsPresent(source) {
		return errors.New("incomplete settings")
	}
	if !c.providerExists(source.HSMProvider) {
		return fmt.Errorf("references unknown HSM provider %q", source.HSMProvider)
	}
	if source.OCSPSignerHSMProvider != "" && !c.providerExists(source.OCSPSignerHSMProvider) {
		return fmt.Errorf("references unknown OCSP signer HSM provider %q", source.OCSPSignerHSMProvider)
	}
	if !ca.EndpointIsValid(source.OCSPResponderEndpoint) {
		return fmt.Errorf("invalid OCSP responder endpoint: %q", source.OCSPResponderEndpoint)
	}
	return nil
}

func (c *Core) createCA(source *store.CAConfig) (*ManagedCA, error) {
	if err := c.validateCAConfig(source); err != nil {
		return nil, err
	}
	caToken, err := c.hsm.OpenToken(source.HSMProvider, source.TokenLabel, source.PIN)
	if err != nil {
		return nil, fmt.Errorf("cannot open HSM token %q: %w", source.TokenLabel, err)
	}
	signerProvider := source.OCSPSignerHSMProvider
	if signerProvider == "" {
		signerProvider = source.HSMProvider
	}
	signerToken, err := c.hsm.OpenToken(signerProvider, source.OCSPSignerTokenLabel, source.OCSPSignerPIN)
	if err != nil {
		return nil, fmt.Errorf("cannot open OCSP signer token %q: %w", source.OCSPSignerTokenLabel, err)
	}

	authority, err := ca.Load(source.CACert, source.OCSPSignerCert, source.Name)
	if err != nil {
		return nil, err
	}
	if err := KeyMatchesCertificate(caToken, source.KeyLabel, authority.Certificate(), startupChallenge); err != nil {
		return nil, fmt.Errorf("CA key %q does not match its certificate: %w", source.KeyLabel, err)
	}
	if err := KeyMatchesCertificate(signerToken, source.OCSPSignerKeyLabel, authority.SignerCertificate(), startupChallenge); err != nil {
		return nil, fmt.Errorf("OCSP signer key %q does not match its certificate: %w", source.OCSPSignerKeyLabel, err)
	}
	if authority.SignerCertificate() != nil && !authority.OCSPSignerAuthorized() {
		c.logger.Warn("OCSP signing certificate is not authorized; OCSP responses will fail until it is renewed",
			"ca", source.Name)
	}
	storeID, err := RegisterCAIdentity(c.store, authority)
	if err != nil {
		return nil, fmt.Errorf("cannot register the CA in the store: %w", err)
	}
	runtime := &ManagedCA{
		Name:                  source.Name,
		CA:                    authority,
		HSMProvider:           source.HSMProvider,
		TokenLabel:            source.TokenLabel,
		KeyLabel:              source.KeyLabel,
		pin:                   source.PIN,
		OCSPSignerHSMProvider: source.OCSPSignerHSMProvider,
		OCSPSignerTokenLabel:  source.OCSPSignerTokenLabel,
		OCSPSignerKeyLabel:    source.OCSPSignerKeyLabel,
		ocspSignerPIN:         source.OCSPSignerPIN,
		CRLPeriodMin:          source.CRLPeriodMin,
		OCSPUpdatePeriodMin:   source.OCSPUpdatePeriodMin,
		OCSPResponderEndpoint: source.OCSPResponderEndpoint,
		StoreID:               storeID,
		token:                 caToken,
		ocspToken:             signerToken,
	}
	runtime.crlNumber.Store(source.CRLNumber)
	c.logger.Info("loaded CA", "ca", source.Name, "store_id", storeID)
	return runtime, nil
}

// ErrCertificateMismatch reports that a signature made with an HSM key does
// not verify against the certificate.
var ErrCertificateMismatch = errors.New("signature does not match the certificate")

// SignError reports that the HSM key could not sign the challenge.  It wraps
// the HSM error, which remains available to errors.Is and errors.As, while
// letting callers distinguish the signing step from key lookup.
type SignError struct{ err error }

// Error returns the underlying HSM error's message.
func (e *SignError) Error() string { return e.err.Error() }

// Unwrap returns the underlying HSM error.
func (e *SignError) Unwrap() error { return e.err }

// KeyMatchesCertificate signs challenge with the HSM key and verifies the
// signature with the certificate public key.  Both startup validation and the
// CLI use this check.
func KeyMatchesCertificate(token *hsm.Token, label string, certificate *x509.Certificate, challenge string) error {
	if certificate == nil {
		return errors.New("certificate is not set")
	}
	signer, err := token.Signer(label)
	if err != nil {
		return err
	}
	hash := crypto.SHA256
	if signer.Info().Type == hsm.KeyMLDSA {
		hash = 0
	}
	signature, err := signer.SignMessage([]byte(challenge), hash)
	if err != nil {
		return &SignError{err: err}
	}
	if err := x509util.VerifyData(certificate.PublicKey, hash, []byte(challenge), signature); err != nil {
		return ErrCertificateMismatch
	}
	return nil
}

// CACount returns the number of currently loaded CAs.
func (c *Core) CACount() int {
	_ = c.refreshCached()
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.cas)
}

// LoadStatus reports the result of the most recent configuration load.  It
// does not trigger a refresh.
func (c *Core) LoadStatus() LoadStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	status := c.loadStatus
	status.Failures = append([]LoadFailure(nil), c.loadStatus.Failures...)
	return status
}

// CAs returns the loaded CAs.  The slice and its elements remain valid while
// the Core is open.
func (c *Core) CAs() []*ManagedCA {
	_ = c.refreshCached()
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*ManagedCA(nil), c.cas...)
}

// CAAt returns the CA at index, or nil when out of range.
func (c *Core) CAAt(index int) *ManagedCA {
	cas := c.CAs()
	if index < 0 || index >= len(cas) {
		return nil
	}
	return cas[index]
}

// CAByName returns the CA whose configuration name matches.
func (c *Core) CAByName(name string) *ManagedCA {
	if name == "" {
		return nil
	}
	_ = c.refreshCached()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, runtime := range c.cas {
		if runtime.Name == name {
			return runtime
		}
	}
	return nil
}

// CAByEndpoint returns the CA whose OCSP responder endpoint matches.  It
// refreshes the CA list first, so it can perform HSM work; request-serving
// paths should use CAByEndpointCached with a background Refresh loop.
func (c *Core) CAByEndpoint(endpoint string) *ManagedCA {
	if endpoint == "" {
		return nil
	}
	_ = c.refreshCached()
	return c.CAByEndpointCached(endpoint)
}

// CAByEndpointCached returns the CA whose endpoint matches without touching
// the store or the HSM.  The result is the current snapshot and remains valid
// for callers that already hold it.
func (c *Core) CAByEndpointCached(endpoint string) *ManagedCA {
	if endpoint == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, runtime := range c.cas {
		if runtime.OCSPResponderEndpoint == endpoint {
			return runtime
		}
	}
	return nil
}

// CAByStoreID returns the loaded CA whose current store identity is id.
func (c *Core) CAByStoreID(id int64) *ManagedCA {
	_ = c.refreshCached()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, runtime := range c.cas {
		if runtime.StoreID == id {
			return runtime
		}
	}
	return nil
}

// Store returns the database opened by this Core.  It stays valid until
// Close and is safe for concurrent use.
func (c *Core) Store() *store.Store { return c.store }

// CRLPublicPath returns the configured CRL publish directory, or "".
func (c *Core) CRLPublicPath() string { return c.crlPublishPath }

// CACertsPublishPath returns the configured CA certificate publish directory,
// or "".
func (c *Core) CACertsPublishPath() string { return c.cacertsPublishPath }

var errNotManaged = errors.New("CA is not managed by this core")

func (c *Core) managed(runtime *ManagedCA) bool {
	if runtime == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, candidate := range c.cas {
		if candidate == runtime {
			return true
		}
	}
	return false
}

// PublishCRL builds, signs and publishes one CA's CRL, and records the CRL
// number in the store.  The outcome is kept on the ManagedCA so the server
// scheduler can retry a failed publication on a short interval.
func (c *Core) PublishCRL(runtime *ManagedCA) error {
	if !c.managed(runtime) {
		return errNotManaged
	}
	err := c.publishCRL(runtime)
	if err != nil {
		runtime.crlFailedAt.Store(time.Now().Unix())
		runtime.crlFailed.Store(true)
	} else {
		runtime.crlFailed.Store(false)
		runtime.crlFailedAt.Store(0)
	}
	runtime.crlAttempts.Add(1)
	return err
}

// preparedRevocation is one stored revocation record after the legacy-data
// checks that CRL publication needs.  A malformed reason disables only the
// reasonCode entry; a serial or time that cannot be encoded makes the record
// unusable for a CRL.
type preparedRevocation struct {
	serial         []byte
	revokedAt      int64
	reason         int
	reasonAdjusted bool
	valid          bool
}

func prepareRevocation(revocation store.Revocation) preparedRevocation {
	prepared := preparedRevocation{
		serial:    revocation.Serial,
		revokedAt: revocation.RevokedAt,
		reason:    revocation.Reason,
		valid:     true,
	}
	if prepared.reason < 0 || prepared.reason > 10 ||
		prepared.reason == 7 || prepared.reason == 8 {
		// Values 7 and 8 are not valid in a full CRL, and an out-of-range
		// value cannot be encoded at all.  The certificate is still revoked,
		// so keep the entry and omit the unknown reason.
		prepared.reason = 0
		prepared.reasonAdjusted = true
	}
	if x509util.ValidateSerial(revocation.Serial) != nil {
		prepared.valid = false
		return prepared
	}
	if _, err := asn1.Marshal(time.Unix(revocation.RevokedAt, 0).UTC()); err != nil {
		prepared.valid = false
	}
	return prepared
}

// serialForLog formats a serial for a diagnostic without letting an
// oversized legacy value produce an unbounded log line.
func serialForLog(serial []byte) string {
	const limit = 32
	if len(serial) > limit {
		return x509util.SerialHex(serial[:limit]) + "..."
	}
	return x509util.SerialHex(serial)
}

func (c *Core) publishCRL(runtime *ManagedCA) error {
	if c.crlPublishPath == "" {
		return fmt.Errorf("CA %s: no CRL publish path is configured", runtime.Name)
	}
	if !ca.NameIsValid(runtime.Name) {
		return errors.New("CA name is not valid as a file name")
	}
	// A long-running Core keeps its runtime after the CA certificate expires.
	// Publishing a CRL whose thisUpdate is past the issuer's notAfter makes
	// strict relying parties reject the whole CRL, so refuse instead.
	if !certificateValidAt(runtime.CA.Certificate(), time.Now()) {
		return fmt.Errorf("CA %s: certificate is not currently valid; refusing to publish a CRL", runtime.Name)
	}
	directory := joinPath(c.crlPublishPath, runtime.Name)
	// The setgid bit keeps new entries in the shared group and 0770 lets both
	// root and the service account publish, matching /opt/anyca/crl.
	if err := makeDirs(directory, crlPublishDirMode); err != nil {
		return fmt.Errorf("CA %s: cannot create the CRL directory %s: %w", runtime.Name, directory, err)
	}
	lock, err := lockFile(joinPath(directory, ".crl.lock"))
	if err != nil {
		return fmt.Errorf("CA %s: cannot lock the CRL directory: %w", runtime.Name, err)
	}
	defer lock.release()
	// A refresh may have replaced this runtime while we waited for the lock.
	// Publishing now would overwrite the new identity's CRL with one signed by
	// the superseded key, so re-check after the lock is held.
	if !c.managed(runtime) {
		return errNotManaged
	}

	revocations, err := c.store.ListRevocations(runtime.StoreID, 0)
	if err != nil {
		return fmt.Errorf("CA %s: cannot read the revocations: %w", runtime.Name, err)
	}
	signer, err := runtime.token.Signer(runtime.KeyLabel)
	if err != nil {
		return fmt.Errorf("CA %s: cannot use the CA key: %w", runtime.Name, err)
	}
	if _, err := x509util.SHA384.Scheme(signer.Public()); err != nil {
		return fmt.Errorf("CA %s: unsupported key type for a CRL: %w", runtime.Name, err)
	}
	number, err := c.store.ReserveCRLNumber(runtime.StoreID)
	if err != nil {
		return fmt.Errorf("CA %s: cannot reserve a CRL number: %w", runtime.Name, err)
	}

	now := time.Now().Unix()
	period := runtime.CRLPeriodMin
	if period == 0 {
		period = DefaultCRLPeriodMin
	}
	builder := crl.NewBuilder()
	if err := builder.SetIssuerCertificate(runtime.CA.CertificateDER()); err != nil {
		return fmt.Errorf("CA %s: cannot set the CRL issuer: %w", runtime.Name, err)
	}
	if err := builder.SetUpdateTimes(now, now+int64(period)*60); err != nil {
		return fmt.Errorf("CA %s: cannot set the CRL update times: %w", runtime.Name, err)
	}
	for _, revocation := range revocations {
		prepared := prepareRevocation(revocation)
		if !prepared.valid {
			// A record that cannot be represented in a CRL must not block
			// every other revocation.  Log it loudly so the operator can
			// repair the store, and keep publishing.
			c.logger.Error("skipping an unencodable revocation record",
				"ca", runtime.Name, "serial_bytes", len(revocation.Serial),
				"revoked_at", revocation.RevokedAt, "reason", revocation.Reason)
			continue
		}
		if prepared.reasonAdjusted {
			c.logger.Warn("ignoring an invalid revocation reason",
				"ca", runtime.Name, "serial", serialForLog(revocation.Serial),
				"reason", revocation.Reason)
		}
		if err := builder.AddRevokedCertificate(prepared.serial, prepared.revokedAt, prepared.reason); err != nil {
			c.logger.Error("skipping an invalid revocation record",
				"ca", runtime.Name, "serial", serialForLog(revocation.Serial),
				"error", err)
			continue
		}
	}
	if err := builder.AddCRLNumber(number); err != nil {
		return fmt.Errorf("CA %s: cannot add the CRL number: %w", runtime.Name, err)
	}
	if err := builder.AddAuthorityKeyIdentifier(); err != nil {
		return fmt.Errorf("CA %s: cannot add the authority key identifier: %w", runtime.Name, err)
	}
	der, err := builder.Create(signer, x509util.SHA384)
	if err != nil {
		return fmt.Errorf("CA %s: cannot build the CRL: %w", runtime.Name, err)
	}
	path := joinPath(directory, runtime.Name+".crl")
	if err := fileutil.WriteFileAtomic(path, der, 0o644); err != nil {
		if !fileutil.Installed(err) {
			return fmt.Errorf("CA %s: cannot publish the CRL: %w", runtime.Name, err)
		}
		// The CRL is in place; only its directory entry was not flushed.
		// Record the number instead of leaving the store behind the file.
		c.logger.Warn("CRL published but its directory could not be synced",
			"ca", runtime.Name, "path", path, "error", err)
	}
	if err := c.store.SetCRLNumber(runtime.Name, number); err != nil {
		return fmt.Errorf("CA %s: cannot record CRL number %d: %w", runtime.Name, number, err)
	}
	runtime.crlNumber.Store(number)
	c.logger.Info("published CRL", "ca", runtime.Name, "number", number, "path", path,
		"revoked", len(revocations), "bytes", len(der))
	return nil
}

// certificateValidAt reports whether certificate is inside its validity
// period at now.
func certificateValidAt(certificate *x509.Certificate, now time.Time) bool {
	if certificate == nil {
		return false
	}
	return !now.Before(certificate.NotBefore) && !now.After(certificate.NotAfter)
}

// PublishCACertificate publishes one CA's DER certificate to
// <cacerts_publish_path>/<CA-name>.crt.
func (c *Core) PublishCACertificate(runtime *ManagedCA) error {
	if !c.managed(runtime) {
		return errNotManaged
	}
	if c.cacertsPublishPath == "" {
		return fmt.Errorf("CA %s: no CA certificate publish path is configured", runtime.Name)
	}
	return c.publishCACertificatePath(runtime)
}

func (c *Core) publishCACertificatePath(runtime *ManagedCA) error {
	path := joinPath(c.cacertsPublishPath, runtime.Name+".crt")
	if err := PublishCACertificateFile(c.cacertsPublishPath, runtime.Name, runtime.CA.CertificateDER()); err != nil {
		if !fileutil.Installed(err) {
			return fmt.Errorf("CA %s: %w", runtime.Name, err)
		}
		c.logger.Warn("CA certificate published but its directory could not be synced",
			"ca", runtime.Name, "path", path, "error", err)
	}
	c.logger.Info("published CA certificate", "ca", runtime.Name, "path", path)
	return nil
}
