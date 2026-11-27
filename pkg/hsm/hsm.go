/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package hsm wraps PKCS #11 modules and tokens for AnyCA.
//
// It uses the raw PKCS #11 layer of github.com/otpki/pkcs11.  That layer
// follows miekg/pkcs11's API but also has a pure Go backend: when
// CGO_ENABLED=0 the module library is loaded at run time with purego, so the
// whole program builds without a C toolchain.
package hsm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	pkcs11 "github.com/otpki/pkcs11/raw"
)

// Errors reported by the HSM layer.
var (
	ErrArgument       = errors.New("hsm: invalid argument")
	ErrModule         = errors.New("hsm: module error")
	ErrTokenNotFound  = errors.New("hsm: token not found")
	ErrPIN            = errors.New("hsm: PIN incorrect")
	ErrNotLoggedIn    = errors.New("hsm: token is not logged in")
	ErrObjectNotFound = errors.New("hsm: key object not found")
	ErrDuplicate      = errors.New("hsm: duplicate key label")
	ErrMechanism      = errors.New("hsm: unsupported mechanism")
	ErrSign           = errors.New("hsm: signature failed")
	ErrVerify         = errors.New("hsm: signature verification failed")
)

// KeyType is a supported asymmetric key type.
type KeyType int

const (
	KeyRSA KeyType = iota
	KeyEC
	KeyMLDSA
)

// Curve is a supported NIST elliptic curve.
type Curve int

const (
	CurveP256 Curve = iota
	CurveP384
	CurveP521
)

// ParameterSet is an ML-DSA parameter set.
type ParameterSet int

const (
	MLDSA44 ParameterSet = iota
	MLDSA65
	MLDSA87
)

// ParseKeyType parses the CLI key type spelling.
func ParseKeyType(text string) (KeyType, bool) {
	switch text {
	case "rsa":
		return KeyRSA, true
	case "ec":
		return KeyEC, true
	case "ml-dsa-44":
		return KeyMLDSA, true
	case "ml-dsa-65":
		return KeyMLDSA, true
	case "ml-dsa-87":
		return KeyMLDSA, true
	}
	return 0, false
}

// ParseKeyTypeAndParameter parses rsa, ec or ml-dsa-NN.
func ParseKeyTypeAndParameter(text string) (KeyType, ParameterSet, bool) {
	switch text {
	case "rsa":
		return KeyRSA, 0, true
	case "ec":
		return KeyEC, 0, true
	case "ml-dsa-44":
		return KeyMLDSA, MLDSA44, true
	case "ml-dsa-65":
		return KeyMLDSA, MLDSA65, true
	case "ml-dsa-87":
		return KeyMLDSA, MLDSA87, true
	}
	return 0, 0, false
}

// ParseCurve parses p256, p384 or p521.
func ParseCurve(text string) (Curve, bool) {
	switch text {
	case "p256":
		return CurveP256, true
	case "p384":
		return CurveP384, true
	case "p521":
		return CurveP521, true
	}
	return 0, false
}

// EllipticCurve returns the crypto/elliptic curve.
func (c Curve) EllipticCurve() elliptic.Curve {
	switch c {
	case CurveP256:
		return elliptic.P256()
	case CurveP384:
		return elliptic.P384()
	default:
		return elliptic.P521()
	}
}

// Name returns the CLI spelling.
func (c Curve) Name() string {
	switch c {
	case CurveP256:
		return "p256"
	case CurveP384:
		return "p384"
	default:
		return "p521"
	}
}

// Label returns the key list spelling, for example ECC-P384.
func (c Curve) Label() string {
	switch c {
	case CurveP256:
		return "ECC-P256"
	case CurveP384:
		return "ECC-P384"
	default:
		return "ECC-P521"
	}
}

// OpenSSLName returns the curve name used by OpenSSL tooling.
func (c Curve) OpenSSLName() string {
	switch c {
	case CurveP256:
		return "prime256v1"
	case CurveP384:
		return "secp384r1"
	default:
		return "secp521r1"
	}
}

// Parameters returns mldsa.Parameters for the set.
func (p ParameterSet) Parameters() mldsa.Parameters {
	switch p {
	case MLDSA44:
		return mldsa.MLDSA44()
	case MLDSA65:
		return mldsa.MLDSA65()
	default:
		return mldsa.MLDSA87()
	}
}

// Label returns ML-DSA-44, ML-DSA-65 or ML-DSA-87.
func (p ParameterSet) Label() string {
	switch p {
	case MLDSA44:
		return "ML-DSA-44"
	case MLDSA65:
		return "ML-DSA-65"
	default:
		return "ML-DSA-87"
	}
}

// CKValue returns CKA_PARAMETER_SET.
func (p ParameterSet) CKValue() uint {
	switch p {
	case MLDSA44:
		return pkcs11.CKP_ML_DSA_44
	case MLDSA65:
		return pkcs11.CKP_ML_DSA_65
	default:
		return pkcs11.CKP_ML_DSA_87
	}
}

// SignatureAlgorithm returns the PKCS #11 CKM_ML_DSA mechanism.  The
// parameter set travels in CKA_PARAMETER_SET on the key.
func (p ParameterSet) SignatureAlgorithm() uint { return pkcs11.CKM_ML_DSA }

// ParseHash parses sha1, sha256, sha384 or sha512.
func ParseHash(text string) (crypto.Hash, bool) {
	switch text {
	case "sha1", "SHA1", "Sha1":
		return crypto.SHA1, true
	case "sha256", "SHA256", "Sha256":
		return crypto.SHA256, true
	case "sha384", "SHA384", "Sha384":
		return crypto.SHA384, true
	case "sha512", "SHA512", "Sha512":
		return crypto.SHA512, true
	}
	return 0, false
}

// HashName returns the CLI spelling of a hash.
func HashName(hash crypto.Hash) string {
	switch hash {
	case crypto.SHA1:
		return "sha1"
	case crypto.SHA256:
		return "sha256"
	case crypto.SHA384:
		return "sha384"
	case crypto.SHA512:
		return "sha512"
	}
	return ""
}

// ModuleInfo describes an initialized PKCS #11 module.
type ModuleInfo struct {
	Manufacturer  string
	Description   string
	CryptokiMajor uint8
	CryptokiMinor uint8
	LibraryMajor  uint8
	LibraryMinor  uint8
}

// TokenInfo describes an open token.
type TokenInfo struct {
	Label        string
	Manufacturer string
	Model        string
	Serial       string
	Flags        uint
	LoggedIn     bool
	SessionCount int
}

// KeyObject is one key object listed from a token.
type KeyObject struct {
	Label        string
	Private      bool
	Type         KeyType
	RSABits      int
	ECParams     []byte
	ParameterSet ParameterSet
}

// AlgorithmLabel formats the key list algorithm name.
func (k KeyObject) AlgorithmLabel() string {
	switch k.Type {
	case KeyRSA:
		if k.RSABits > 0 {
			return fmt.Sprintf("RSA%d", k.RSABits)
		}
		return "RSA-UNKNOWN"
	case KeyMLDSA:
		return k.ParameterSet.Label()
	default:
		curve, ok := curveFromECParams(k.ECParams)
		if !ok {
			return "ECC-UNKNOWN"
		}
		return curve.Label()
	}
}

// Curve returns the EC curve when known.
func (k KeyObject) Curve() (Curve, bool) {
	return curveFromECParams(k.ECParams)
}

// KeyInfo is exported public key material and its parameters.
type KeyInfo struct {
	Type         KeyType
	RSABits      int
	Curve        Curve
	ECParams     []byte
	ParameterSet ParameterSet
	Public       crypto.PublicKey
}

// AlgorithmLabel formats the key algorithm.
func (k *KeyInfo) AlgorithmLabel() string {
	if k.Type == KeyRSA {
		if k.RSABits > 0 {
			return fmt.Sprintf("RSA%d", k.RSABits)
		}
		return "RSA-UNKNOWN"
	}
	if k.Type == KeyMLDSA {
		return k.ParameterSet.Label()
	}
	return k.Curve.Label()
}

type rawModule struct {
	path string
	ctx  *pkcs11.Ctx
}

// moduleEntry is the process-wide reference-counted state of one PKCS #11
// module.  C_Initialize and C_Finalize are module-level operations, so every
// Manager in the process must share one initialization.
type moduleEntry struct {
	module  *rawModule
	refs    int
	ownInit bool
}

var moduleRegistry = struct {
	sync.Mutex
	entries map[string]*moduleEntry
}{entries: make(map[string]*moduleEntry)}

// canonicalModulePath returns a stable registry key for a PKCS #11 library.
// The same library reached through a relative path, a redundant path
// component or a symlink must share one initialization and reference count.
func canonicalModulePath(path string) string {
	canonical := path
	if absolute, err := filepath.Abs(canonical); err == nil {
		canonical = absolute
	}
	if resolved, err := filepath.EvalSymlinks(canonical); err == nil {
		canonical = resolved
	}
	if runtime.GOOS == "windows" {
		canonical = strings.ToLower(canonical)
	}
	return canonical
}

// acquireModule returns the process-wide module for path, opening and
// initializing it on first use.  Every successful call must be paired with
// releaseModule.
func acquireModule(path string) (*rawModule, error) {
	key := canonicalModulePath(path)
	moduleRegistry.Lock()
	defer moduleRegistry.Unlock()
	if entry, ok := moduleRegistry.entries[key]; ok {
		entry.refs++
		return entry.module, nil
	}
	ctx, err := pkcs11.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot load PKCS #11 library %s: %v", ErrModule, path, err)
	}
	module := &rawModule{path: path, ctx: ctx}
	ownInit := true
	if err := ctx.Initialize(); err != nil {
		if !pkcs11.IsError(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
			ctx.Destroy()
			return nil, fmt.Errorf("%w: cannot initialize PKCS #11 library %s: %v", ErrModule, path, err)
		}
		// Another component in this process initialized the library.  Do not
		// finalize it when our last reference goes away.
		ownInit = false
	}
	moduleRegistry.entries[key] = &moduleEntry{module: module, refs: 1, ownInit: ownInit}
	return module, nil
}

// releaseModule drops one reference.  The last user finalizes a module this
// process initialized and unloads the library handle.  Finalization happens
// while the registry is locked, so a concurrent acquire cannot observe a
// module that is about to be finalized and initialize the library underneath
// this user.
func releaseModule(path string) {
	key := canonicalModulePath(path)
	moduleRegistry.Lock()
	defer moduleRegistry.Unlock()
	entry, ok := moduleRegistry.entries[key]
	if !ok {
		return
	}
	entry.refs--
	if entry.refs > 0 {
		return
	}
	delete(moduleRegistry.entries, key)
	if entry.ownInit {
		entry.module.ctx.Finalize()
	}
	entry.module.ctx.Destroy()
}

// Provider describes one configured PKCS #11 module.
type Provider struct {
	Name    string
	Library string
	Model   string
	Serial  string
}

// Manager owns the loaded PKCS #11 modules and tokens used by one Core.
// Modules are process-wide and reference-counted, so multiple Managers (and
// therefore multiple Cores) can share the same library safely.
type Manager struct {
	mu        sync.Mutex
	providers map[string]*Provider
	modules   map[string]*rawModule
	tokens    map[string]*Token
	closed    bool
	// ops counts PKCS #11 calls in flight.  Close waits for them before
	// finalizing the modules, so a concurrent operation never runs against a
	// destroyed library handle.
	ops sync.WaitGroup
}

// NewManager creates a manager for providers.  Providers with an empty name
// are ignored, and a nil slice means no provider can be resolved.
func NewManager(providers []Provider) *Manager {
	m := &Manager{
		providers: make(map[string]*Provider),
		modules:   make(map[string]*rawModule),
		tokens:    make(map[string]*Token),
	}
	for i := range providers {
		provider := providers[i]
		if provider.Name != "" {
			m.providers[provider.Name] = &provider
		}
	}
	return m
}

// Provider returns the named provider entry.
func (m *Manager) Provider(name string) (*Provider, error) {
	provider, ok := m.providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown HSM provider: %s", name)
	}
	return provider, nil
}

func (m *Manager) rawModule(path string) (*rawModule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Close sets the module and token maps to nil after marking the manager
	// closed.  An operation that registered with beginOp before Close can
	// still reach this function, so the closed check must be repeated here;
	// without it the map assignment below panics.
	if m.closed {
		return nil, fmt.Errorf("%w: manager is closed", ErrModule)
	}
	if module, ok := m.modules[path]; ok {
		return module, nil
	}
	module, err := acquireModule(path)
	if err != nil {
		return nil, err
	}
	m.modules[path] = module
	return module, nil
}

// OpenToken opens provider's token by label.  A nonempty PIN logs in.  The
// same token is shared between callers.
func (m *Manager) OpenToken(providerName, tokenLabel, pin string) (*Token, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: manager is closed", ErrModule)
	}
	if token, ok := m.tokens[providerName+"\x00"+tokenLabel]; ok {
		m.mu.Unlock()
		return m.adoptTokenPIN(token, pin)
	}
	m.mu.Unlock()

	if err := m.beginOp(); err != nil {
		return nil, err
	}
	defer m.endOp()

	provider, err := m.Provider(providerName)
	if err != nil {
		return nil, err
	}
	if provider.Library == "" {
		return nil, fmt.Errorf("%w: provider %q has no library", ErrModule, provider.Name)
	}
	login := pin != ""
	module, err := m.rawModule(provider.Library)
	if err != nil {
		return nil, err
	}
	slot, err := findSlot(module.ctx, tokenLabel)
	if err != nil {
		return nil, err
	}
	token := &Token{
		manager:    m,
		provider:   *provider,
		tokenLabel: tokenLabel,
		module:     module,
		slot:       slot,
		pin:        []byte(pin),
		gate:       make(chan struct{}, 1),
	}
	token.loggedIn.Store(login)
	if login {
		if err := token.withSession(true, func(*pkcs11.Ctx, pkcs11.SessionHandle) error { return nil }); err != nil {
			token.clearPIN()
			return nil, err
		}
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		token.clearPIN()
		return nil, fmt.Errorf("%w: manager is closed", ErrModule)
	}
	if existing, ok := m.tokens[providerName+"\x00"+tokenLabel]; ok {
		m.mu.Unlock()
		token.clearPIN()
		return m.adoptTokenPIN(existing, pin)
	}
	m.tokens[providerName+"\x00"+tokenLabel] = token
	m.mu.Unlock()
	return token, nil
}

// adoptTokenPIN handles an OpenToken call for an already cached token.  The
// token may have been opened with another PIN before an out-of-band PIN
// change (hsm pin-set).  A new PIN is verified against the token before it
// replaces the cached one, so a stale configuration fails on reload instead
// of at the next login.  An empty PIN reuses the credentials the token was
// opened with.
func (m *Manager) adoptTokenPIN(token *Token, pin string) (*Token, error) {
	if pin == "" || token.pinMatches(pin) {
		return token, nil
	}
	// Serialize with every operation that opens a session: C_Login only
	// proves the PIN while no other session of this process is logged in.
	if err := token.beginOp(context.Background()); err != nil {
		return nil, err
	}
	defer token.endOp()
	if token.pinMatches(pin) {
		return token, nil
	}
	pinBytes := []byte(pin)
	defer clear(pinBytes)
	if err := token.verifyPINLocked(pinBytes); err != nil {
		return nil, fmt.Errorf("%w: token %q rejected the newly configured PIN: %v",
			ErrPIN, token.tokenLabel, err)
	}
	token.setPIN(pinBytes)
	token.loggedIn.Store(true)
	return token, nil
}

// verifyPINLocked logs in on a fresh session without changing the cached
// credentials.  The caller must hold the token operation gate and owns pin.
func (t *Token) verifyPINLocked(pin []byte) error {
	flags := uint(pkcs11.CKF_SERIAL_SESSION | pkcs11.CKF_RW_SESSION)
	session, err := t.module.ctx.OpenSession(t.slot, flags)
	if err != nil {
		return pkcs11Error("C_OpenSession", err)
	}
	defer t.module.ctx.CloseSession(session)
	if err := t.module.ctx.Login(session, pkcs11.CKU_USER, pin); err != nil {
		if pkcs11.IsError(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
			return fmt.Errorf("%w: cannot verify the PIN while the token is logged in", ErrPIN)
		}
		return pkcs11Error("C_Login", err)
	}
	return nil
}

func findSlot(ctx *pkcs11.Ctx, label string) (pkcs11.SlotID, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("%w: cannot list slots: %v", ErrModule, err)
	}
	for _, slot := range slots {
		info, err := ctx.GetTokenInfo(slot)
		if err != nil {
			continue
		}
		if info.Label == label {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("%w: no token with label %q", ErrTokenNotFound, label)
}

// beginOp registers an in-flight PKCS #11 operation.  Once Close marks the
// manager closed no new operation starts, which makes a following
// sync.WaitGroup.Wait safe.
func (m *Manager) beginOp() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return fmt.Errorf("%w: manager is closed", ErrModule)
	}
	m.ops.Add(1)
	return nil
}

func (m *Manager) endOp() { m.ops.Done() }

// Close waits for operations started before Close and releases this
// manager's module references.  A module is finalized only when the last
// Manager in the process releases it; an operation already blocked inside the
// PKCS #11 library cannot be interrupted.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	modules := m.modules
	tokens := m.tokens
	m.modules = nil
	m.tokens = nil
	m.mu.Unlock()

	// No beginOp can succeed after closed was set under m.mu, so the wait
	// cannot miss an operation that is about to start.
	m.ops.Wait()
	for _, token := range tokens {
		token.clearPIN()
	}
	for path := range modules {
		releaseModule(path)
	}
}

// Token is an open PKCS #11 token.
type Token struct {
	manager    *Manager
	provider   Provider
	tokenLabel string
	module     *rawModule
	slot       pkcs11.SlotID
	pin        []byte
	pinMu      sync.RWMutex
	loggedIn   atomic.Bool
	gate       chan struct{}
	sessions   int32
}

// pinCopy returns a copy of the cached PIN under the PIN lock.  The caller
// owns the copy and must zero it when done.
func (t *Token) pinCopy() []byte {
	t.pinMu.RLock()
	defer t.pinMu.RUnlock()
	return append([]byte(nil), t.pin...)
}

// pinMatches reports whether the cached PIN equals pin.
func (t *Token) pinMatches(pin string) bool {
	t.pinMu.RLock()
	defer t.pinMu.RUnlock()
	return bytes.Equal(t.pin, []byte(pin))
}

// pinEmpty reports whether the token was opened without a PIN.
func (t *Token) pinEmpty() bool {
	t.pinMu.RLock()
	defer t.pinMu.RUnlock()
	return len(t.pin) == 0
}

// setPIN replaces the cached PIN and zeroes the previous value.
func (t *Token) setPIN(pin []byte) {
	t.pinMu.Lock()
	clear(t.pin)
	t.pin = append(t.pin[:0], pin...)
	t.pinMu.Unlock()
}

// clearPIN zeroes and drops the cached PIN.
func (t *Token) clearPIN() {
	t.pinMu.Lock()
	clear(t.pin)
	t.pin = nil
	t.pinMu.Unlock()
}

// beginOp acquires the per-token operation gate, honoring ctx while waiting,
// and registers the operation with the manager so Close cannot finalize the
// module underneath it.  The gate serializes every session and direct module
// call on this token, because PKCS #11 login state is per-process.
func (t *Token) beginOp(ctx context.Context) error {
	select {
	case t.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := t.manager.beginOp(); err != nil {
		<-t.gate
		return err
	}
	return nil
}

func (t *Token) endOp() {
	t.manager.endOp()
	<-t.gate
}

// ProviderName returns the hsm_providers entry name.
func (t *Token) ProviderName() string { return t.provider.Name }

// TokenLabel returns the PKCS #11 token label.
func (t *Token) TokenLabel() string {
	return t.tokenLabel
}

// Login reports whether the token was opened with a login.
func (t *Token) Login() bool { return t.loggedIn.Load() }

// SessionCount returns the number of raw operation sessions currently open.
func (t *Token) SessionCount() int { return int(atomic.LoadInt32(&t.sessions)) }

// ModuleInfo returns information about the loaded module.
func (t *Token) ModuleInfo() (ModuleInfo, error) {
	if err := t.manager.beginOp(); err != nil {
		return ModuleInfo{}, err
	}
	defer t.manager.endOp()
	info, err := t.module.ctx.GetInfo()
	if err != nil {
		return ModuleInfo{}, fmt.Errorf("%w: %v", ErrModule, err)
	}
	return ModuleInfo{
		Manufacturer:  info.ManufacturerID,
		Description:   info.LibraryDescription,
		CryptokiMajor: info.CryptokiVersion.Major,
		CryptokiMinor: info.CryptokiVersion.Minor,
		LibraryMajor:  info.LibraryVersion.Major,
		LibraryMinor:  info.LibraryVersion.Minor,
	}, nil
}

// TokenInfo returns current token information.
func (t *Token) TokenInfo() (TokenInfo, error) {
	if err := t.manager.beginOp(); err != nil {
		return TokenInfo{}, err
	}
	defer t.manager.endOp()
	info, err := t.module.ctx.GetTokenInfo(t.slot)
	if err != nil {
		return TokenInfo{}, fmt.Errorf("%w: %v", ErrModule, err)
	}
	return TokenInfo{
		Label:        info.Label,
		Manufacturer: info.ManufacturerID,
		Model:        info.Model,
		Serial:       info.SerialNumber,
		Flags:        info.Flags,
		LoggedIn:     t.loggedIn.Load(),
		SessionCount: t.SessionCount(),
	}, nil
}

func pkcs11Error(op string, err error) error {
	if err == nil {
		return nil
	}
	if pkcs11.IsError(err, pkcs11.CKR_PIN_INCORRECT) || pkcs11.IsError(err, pkcs11.CKR_PIN_INVALID) ||
		pkcs11.IsError(err, pkcs11.CKR_PIN_LEN_RANGE) || pkcs11.IsError(err, pkcs11.CKR_PIN_EXPIRED) ||
		pkcs11.IsError(err, pkcs11.CKR_PIN_LOCKED) {
		return fmt.Errorf("%w: %s: %v", ErrPIN, op, err)
	}
	if pkcs11.IsError(err, pkcs11.CKR_USER_NOT_LOGGED_IN) {
		return fmt.Errorf("%w: %s: %v", ErrNotLoggedIn, op, err)
	}
	return fmt.Errorf("%w: %s: %v", ErrModule, op, err)
}

// withSession runs fn on a fresh PKCS #11 session.  Tokens opened with a PIN
// use a read-write session and log in for every operation, because PKCS #11
// login state ends when the last session closes.
func (t *Token) withSession(rw bool, fn func(*pkcs11.Ctx, pkcs11.SessionHandle) error) error {
	return t.withSessionContext(context.Background(), rw, fn)
}

// withSessionContext is withSession with cancellation while waiting for the
// per-token operation gate.  Once fn runs, a blocking PKCS #11 call cannot be
// interrupted by ctx.
func (t *Token) withSessionContext(ctx context.Context, rw bool,
	fn func(*pkcs11.Ctx, pkcs11.SessionHandle) error) error {
	if err := t.beginOp(ctx); err != nil {
		return err
	}
	defer t.endOp()
	pin := t.pinCopy()
	defer clear(pin)
	login := len(pin) != 0
	if login {
		rw = true
	}
	flags := uint(pkcs11.CKF_SERIAL_SESSION)
	if rw {
		flags |= pkcs11.CKF_RW_SESSION
	}
	session, err := t.module.ctx.OpenSession(t.slot, flags)
	if err != nil {
		return pkcs11Error("C_OpenSession", err)
	}
	atomic.AddInt32(&t.sessions, 1)
	defer func() {
		t.module.ctx.CloseSession(session)
		atomic.AddInt32(&t.sessions, -1)
	}()
	if login {
		err := t.module.ctx.Login(session, pkcs11.CKU_USER, pin)
		if err != nil && !pkcs11.IsError(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
			return pkcs11Error("C_Login", err)
		}
	}
	return fn(t.module.ctx, session)
}

func (t *Token) findObject(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, class uint, label string) (pkcs11.ObjectHandle, bool, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	if err := ctx.FindObjectsInit(session, template); err != nil {
		return 0, false, pkcs11Error("C_FindObjectsInit", err)
	}
	handles, _, findErr := ctx.FindObjects(session, 32)
	finalErr := ctx.FindObjectsFinal(session)
	if findErr != nil {
		return 0, false, pkcs11Error("C_FindObjects", findErr)
	}
	if finalErr != nil {
		return 0, false, pkcs11Error("C_FindObjectsFinal", finalErr)
	}
	if len(handles) == 0 {
		return 0, false, nil
	}
	return handles[0], true, nil
}

func (t *Token) getAttribute(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, attribute uint) ([]byte, bool, error) {
	attr := pkcs11.NewAttribute(attribute, nil)
	values, err := ctx.GetAttributeValue(session, object, []*pkcs11.Attribute{attr})
	if err != nil {
		var queryErr *pkcs11.AttributeQueryError
		if !errors.As(err, &queryErr) {
			return nil, false, pkcs11Error("C_GetAttributeValue", err)
		}
		// Unavailable or sensitive attributes are reported per attribute with
		// a nil Value; only a login failure hides the whole object.
		for _, cause := range queryErr.Unwrap() {
			if pkcs11.IsError(cause, pkcs11.CKR_USER_NOT_LOGGED_IN) {
				return nil, false, pkcs11Error("C_GetAttributeValue", cause)
			}
		}
	}
	for _, value := range values {
		if value != nil && value.Type == attribute && value.Value != nil {
			return value.Value, true, nil
		}
	}
	return nil, false, nil
}

func (t *Token) getULong(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, attribute uint) (uint, bool, error) {
	value, ok, err := t.getAttribute(ctx, session, object, attribute)
	if err != nil || !ok {
		return 0, ok, err
	}
	switch len(value) {
	case 4:
		v := uint(value[0]) | uint(value[1])<<8 | uint(value[2])<<16 | uint(value[3])<<24
		return v, true, nil
	case 8:
		var v uint64
		for i := 7; i >= 0; i-- {
			v = v<<8 | uint64(value[i])
		}
		return uint(v), true, nil
	default:
		return 0, false, fmt.Errorf("%w: C_GetAttributeValue returned an invalid integer", ErrModule)
	}
}

func (t *Token) getBool(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, attribute uint) (bool, error) {
	value, ok, err := t.getAttribute(ctx, session, object, attribute)
	if err != nil {
		return false, err
	}
	return ok && len(value) > 0 && value[0] != 0, nil
}

func bitLength(value []byte) int {
	for len(value) > 0 && value[0] == 0 {
		value = value[1:]
	}
	if len(value) == 0 {
		return 0
	}
	bits := (len(value) - 1) * 8
	for top := value[0]; top != 0; top >>= 1 {
		bits++
	}
	return bits
}

// ListKeyObjects lists RSA, EC and ML-DSA private then public key objects.
func (t *Token) ListKeyObjects() ([]KeyObject, error) {
	var result []KeyObject
	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		err := t.withSession(false, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
			template := []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
			}
			if err := ctx.FindObjectsInit(session, template); err != nil {
				return pkcs11Error("C_FindObjectsInit", err)
			}
			defer ctx.FindObjectsFinal(session)
			for {
				handles, _, err := ctx.FindObjects(session, 32)
				if err != nil {
					return pkcs11Error("C_FindObjects", err)
				}
				if len(handles) == 0 {
					break
				}
				for _, handle := range handles {
					object, include, err := t.readKeyObject(ctx, session, handle, class == pkcs11.CKO_PRIVATE_KEY)
					if err != nil {
						return err
					}
					if include {
						result = append(result, object)
					}
				}
			}
			return nil
		})
		if err != nil {
			if errors.Is(err, ErrNotLoggedIn) && class == pkcs11.CKO_PRIVATE_KEY {
				continue
			}
			return nil, err
		}
	}
	return result, nil
}

func (t *Token) readKeyObject(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, private bool) (KeyObject, bool, error) {
	result := KeyObject{Private: private}
	keyType, ok, err := t.getULong(ctx, session, object, pkcs11.CKA_KEY_TYPE)
	if err != nil {
		return result, false, err
	}
	if !ok {
		return result, false, nil
	}
	label, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_LABEL)
	if err != nil {
		return result, false, err
	}
	if !ok || len(label) == 0 {
		return result, false, nil
	}
	result.Label = string(label)
	switch keyType {
	case pkcs11.CKK_RSA:
		result.Type = KeyRSA
		if bits, ok, err := t.getULong(ctx, session, object, pkcs11.CKA_MODULUS_BITS); err != nil {
			return result, false, err
		} else if ok && bits > 0 {
			result.RSABits = int(bits)
		} else if modulus, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_MODULUS); err != nil {
			return result, false, err
		} else if ok {
			result.RSABits = bitLength(modulus)
		}
	case pkcs11.CKK_EC:
		result.Type = KeyEC
		if params, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_EC_PARAMS); err != nil {
			return result, false, err
		} else if ok {
			result.ECParams = append([]byte(nil), params...)
		}
	case pkcs11.CKK_ML_DSA:
		result.Type = KeyMLDSA
		value, ok, err := t.getULong(ctx, session, object, pkcs11.CKA_PARAMETER_SET)
		if err != nil {
			return result, false, err
		}
		if !ok {
			return result, false, nil
		}
		switch value {
		case pkcs11.CKP_ML_DSA_44:
			result.ParameterSet = MLDSA44
		case pkcs11.CKP_ML_DSA_65:
			result.ParameterSet = MLDSA65
		case pkcs11.CKP_ML_DSA_87:
			result.ParameterSet = MLDSA87
		default:
			return result, false, nil
		}
	default:
		return result, false, nil
	}
	return result, true, nil
}

// PublicKey reads the public key with the given label.
func (t *Token) PublicKey(label string) (*KeyInfo, error) {
	return t.PublicKeyContext(context.Background(), label)
}

// PublicKeyContext is PublicKey with cancellation while waiting for the
// token operation gate.
func (t *Token) PublicKeyContext(ctx context.Context, label string) (*KeyInfo, error) {
	if label == "" {
		return nil, fmt.Errorf("%w: key label is empty", ErrArgument)
	}
	var info *KeyInfo
	err := t.withSessionContext(ctx, false, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		object, found, err := t.findObject(ctx, session, pkcs11.CKO_PUBLIC_KEY, label)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: no public key with label %q", ErrObjectNotFound, label)
		}
		keyType, ok, err := t.getULong(ctx, session, object, pkcs11.CKA_KEY_TYPE)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: key has no CKA_KEY_TYPE", ErrModule)
		}
		switch keyType {
		case pkcs11.CKK_RSA:
			modulus, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_MODULUS)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: RSA key has no modulus", ErrModule)
			}
			exponent, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_PUBLIC_EXPONENT)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: RSA key has no exponent", ErrModule)
			}
			e := new(big.Int).SetBytes(exponent)
			if !e.IsInt64() || e.Int64() > int64(^uint(0)>>1) {
				return fmt.Errorf("%w: invalid RSA exponent", ErrModule)
			}
			info = &KeyInfo{
				Type:    KeyRSA,
				RSABits: bitLength(modulus),
				Public:  &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(e.Int64())},
			}
		case pkcs11.CKK_EC:
			params, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_EC_PARAMS)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: EC key has no CKA_EC_PARAMS", ErrModule)
			}
			curve, ok := curveFromECParams(params)
			if !ok {
				return fmt.Errorf("%w: unsupported EC parameters", ErrMechanism)
			}
			encoded, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_EC_POINT)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: EC key has no CKA_EC_POINT", ErrModule)
			}
			point, err := ecPoint(encoded, 1+2*((curve.EllipticCurve().Params().BitSize+7)/8))
			if err != nil {
				return err
			}
			x, y := elliptic.Unmarshal(curve.EllipticCurve(), point)
			if x == nil {
				return fmt.Errorf("%w: invalid EC point", ErrModule)
			}
			info = &KeyInfo{
				Type:     KeyEC,
				Curve:    curve,
				ECParams: append([]byte(nil), params...),
				Public:   &ecdsa.PublicKey{Curve: curve.EllipticCurve(), X: x, Y: y},
			}
		case pkcs11.CKK_ML_DSA:
			value, ok, err := t.getULong(ctx, session, object, pkcs11.CKA_PARAMETER_SET)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: ML-DSA key has no CKA_PARAMETER_SET", ErrMechanism)
			}
			var set ParameterSet
			switch value {
			case pkcs11.CKP_ML_DSA_44:
				set = MLDSA44
			case pkcs11.CKP_ML_DSA_65:
				set = MLDSA65
			case pkcs11.CKP_ML_DSA_87:
				set = MLDSA87
			default:
				return fmt.Errorf("%w: unsupported ML-DSA parameter set 0x%x", ErrMechanism, value)
			}
			raw, ok, err := t.getAttribute(ctx, session, object, pkcs11.CKA_VALUE)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: ML-DSA key has no CKA_VALUE", ErrModule)
			}
			public, err := mldsa.NewPublicKey(set.Parameters(), raw)
			if err != nil {
				return fmt.Errorf("%w: invalid ML-DSA public key: %v", ErrModule, err)
			}
			info = &KeyInfo{Type: KeyMLDSA, ParameterSet: set, Public: public}
		default:
			return fmt.Errorf("%w: unsupported key type 0x%x", ErrMechanism, keyType)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

func curveFromECParams(params []byte) (Curve, bool) {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(params, &oid); err != nil || len(rest) != 0 {
		return 0, false
	}
	switch oid.String() {
	case "1.2.840.10045.3.1.7":
		return CurveP256, true
	case "1.3.132.0.34":
		return CurveP384, true
	case "1.3.132.0.35":
		return CurveP521, true
	}
	return 0, false
}

func curveOID(curve Curve) ([]byte, error) {
	var oid asn1.ObjectIdentifier
	switch curve {
	case CurveP256:
		oid = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	case CurveP384:
		oid = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	case CurveP521:
		oid = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	default:
		return nil, fmt.Errorf("%w: unsupported curve", ErrArgument)
	}
	return asn1.Marshal(oid)
}

// ecPoint decodes a CKA_EC_POINT value.  PKCS #11 specifies a DER OCTET
// STRING wrapping the point, but some modules return the uncompressed point
// directly.  Only accept the ASN.1 form when the decoded point has the
// expected size; otherwise a raw point whose first coordinate byte happens to
// look like a DER length would be truncated and rejected.
func ecPoint(encoded []byte, expectedLength int) ([]byte, error) {
	var point []byte
	if rest, err := asn1.Unmarshal(encoded, &point); err == nil && len(rest) == 0 &&
		len(point) == expectedLength && len(point) > 0 && point[0] == 4 {
		return point, nil
	}
	return encoded, nil
}

// ExistsKey reports whether a private or public key object with label exists.
func (t *Token) ExistsKey(label string) (bool, error) {
	found := false
	err := t.withSession(false, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
			_, ok, err := t.findObject(ctx, session, class, label)
			if err != nil {
				if errors.Is(err, ErrNotLoggedIn) {
					continue
				}
				return err
			}
			if ok {
				found = true
				return nil
			}
		}
		return nil
	})
	return found, err
}

// GenerateRSA generates a persistent RSA key pair.
func (t *Token) GenerateRSA(bits int, label string) error {
	if bits < 2048 || bits > 16384 {
		return fmt.Errorf("%w: RSA key size must be between 2048 and 16384", ErrArgument)
	}
	if err := t.requireLogin(); err != nil {
		return err
	}
	id := []byte(label)
	public := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, bits),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	private := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	return t.generateKeyPair(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, label, public, private)
}

// GenerateEC generates a persistent EC key pair.
func (t *Token) GenerateEC(curve Curve, label string) error {
	if err := t.requireLogin(); err != nil {
		return err
	}
	params, err := curveOID(curve)
	if err != nil {
		return err
	}
	id := []byte(label)
	public := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, params),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	private := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	return t.generateKeyPair(pkcs11.CKM_EC_KEY_PAIR_GEN, label, public, private)
}

// GenerateMLDSA generates a persistent ML-DSA key pair.
func (t *Token) GenerateMLDSA(set ParameterSet, label string) error {
	if err := t.requireLogin(); err != nil {
		return err
	}
	id := []byte(label)
	public := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_ML_DSA),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, set.CKValue()),
	}
	private := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PARAMETER_SET, set.CKValue()),
	}
	return t.generateKeyPair(pkcs11.CKM_ML_DSA_KEY_PAIR_GEN, label, public, private)
}

func (t *Token) generateKeyPair(mechanism uint, label string, public, private []*pkcs11.Attribute) error {
	if label == "" {
		return fmt.Errorf("%w: key label is empty", ErrArgument)
	}
	return t.withSession(true, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		// Check and generate under one gate acquisition so concurrent
		// generations in this process cannot both pass the check.  PKCS #11
		// has no atomic uniqueness constraint, so a concurrent generation
		// from another process can still create a duplicate label.
		if err := t.checkDuplicateInSession(ctx, session, label); err != nil {
			return err
		}
		mechanisms := []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)}
		if _, _, err := ctx.GenerateKeyPair(session, mechanisms, public, private); err != nil {
			return pkcs11Error("C_GenerateKeyPair", err)
		}
		return nil
	})
}

func (t *Token) requireLogin() error {
	if t.pinEmpty() {
		return fmt.Errorf("%w: the token must be logged in to generate a key", ErrNotLoggedIn)
	}
	return nil
}

// checkDuplicateInSession reports an existing object with label's class.  The
// caller must hold the token operation gate and pass its session, so the check
// and a following C_GenerateKeyPair are not interleaved by another operation
// in this process.
func (t *Token) checkDuplicateInSession(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, label string) error {
	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		_, found, err := t.findObject(ctx, session, class, label)
		if err != nil {
			return err
		}
		if found {
			kind := "private"
			if class == pkcs11.CKO_PUBLIC_KEY {
				kind = "public"
			}
			return fmt.Errorf("%w: a %s key with label %q already exists", ErrDuplicate, kind, label)
		}
	}
	return nil
}

// DeleteKeyPair destroys every private and public object with label, so a
// duplicate label left by a concurrent generation can be cleaned up.
func (t *Token) DeleteKeyPair(label string) error {
	if label == "" {
		return fmt.Errorf("%w: key label is empty", ErrArgument)
	}
	return t.withSession(true, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
			for {
				object, found, err := t.findObject(ctx, session, class, label)
				if err != nil {
					return err
				}
				if !found {
					break
				}
				if err := ctx.DestroyObject(session, object); err != nil {
					return pkcs11Error("C_DestroyObject", err)
				}
			}
		}
		return nil
	})
}

// SetPIN changes the token user PIN.
func (t *Token) SetPIN(oldPIN, newPIN string) error {
	if oldPIN == "" || newPIN == "" {
		return fmt.Errorf("%w: PIN must not be empty", ErrArgument)
	}
	oldPINBytes := []byte(oldPIN)
	defer clear(oldPINBytes)
	newPINBytes := []byte(newPIN)
	defer clear(newPINBytes)
	err := t.withSession(true, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		if err := ctx.SetPIN(session, oldPINBytes, newPINBytes); err != nil {
			return pkcs11Error("C_SetPIN", err)
		}
		return nil
	})
	if err == nil {
		t.setPIN(newPINBytes)
	}
	return err
}

// Digest hashes data with the token.
func (t *Token) Digest(hash crypto.Hash, data []byte) ([]byte, error) {
	mechanism, ok := digestMechanism(hash)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported digest %s", ErrMechanism, HashName(hash))
	}
	var digest []byte
	err := t.withSession(false, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		if err := ctx.DigestInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)}); err != nil {
			return pkcs11Error("C_DigestInit", err)
		}
		var err error
		digest, err = ctx.Digest(session, data)
		if err != nil {
			return pkcs11Error("C_Digest", err)
		}
		return nil
	})
	return digest, err
}

func digestMechanism(hash crypto.Hash) (uint, bool) {
	switch hash {
	case crypto.SHA1:
		return pkcs11.CKM_SHA_1, true
	case crypto.SHA256:
		return pkcs11.CKM_SHA256, true
	case crypto.SHA384:
		return pkcs11.CKM_SHA384, true
	case crypto.SHA512:
		return pkcs11.CKM_SHA512, true
	}
	return 0, false
}

// Random returns n random bytes from the token.
func (t *Token) Random(n int) ([]byte, error) {
	var data []byte
	err := t.withSession(false, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		var err error
		data, err = ctx.GenerateRandom(session, n)
		if err != nil {
			return pkcs11Error("C_GenerateRandom", err)
		}
		return nil
	})
	return data, err
}
