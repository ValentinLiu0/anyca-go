/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/core"
	"github.com/ValentinLiu0/anyca/pkg/fileutil"
	"github.com/ValentinLiu0/anyca/pkg/hsm"
	"github.com/ValentinLiu0/anyca/pkg/pkcs11uri"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// hsmKey locates one private key in a token.
type hsmKey struct {
	provider string
	token    string
	pin      string
	label    string
}

// loadedCA is a CA configuration loaded into memory for certificate matching.
type loadedCA struct {
	name    string
	ca      *ca.CA
	storeID int64
}

// commandContext holds the configuration and store used by one command.
type commandContext struct {
	cfg     *config.Config
	store   *store.Store
	loaded  []loadedCA
	loadCAs bool
}

// loadConfig loads the HSM provider file and, when -p/--profile was given,
// the certificate profile file.  The database path comes from -d/--database.
func (a *app) loadConfig() (*config.Config, error) {
	if a.hsmConfigPath == "" {
		return nil, errors.New("-m/--hsm-config is required")
	}
	cfg, err := config.Load(a.databasePath, a.hsmConfigPath, a.profilePath)
	if err != nil {
		return nil, err
	}
	cfg.CRLPublicPath = a.crlPublishPath
	cfg.CACertsPublishPath = a.cacertsPublishPath
	return cfg, nil
}

func (a *app) contextInit(loadCAs bool) (*commandContext, bool) {
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return nil, false
	}
	context := &commandContext{cfg: cfg, loadCAs: loadCAs}
	if cfg.Store.Path == "" {
		a.errorf("-d/--database is required")
		return nil, false
	}
	database, err := store.Open(cfg.Store.Path)
	if err != nil {
		// store.Open already reports the path, the failed step and the root
		// cause; keep that message instead of hiding the cause behind a
		// second "cannot open store" prefix.
		var openErr *store.OpenError
		if errors.As(err, &openErr) {
			a.errorf("%v", err)
		} else {
			a.errorf("cannot open store %s: %v", cfg.Store.Path, err)
		}
		return nil, false
	}
	context.store = database
	if loadCAs && !a.loadCAs(context) {
		context.close()
		return nil, false
	}
	return context, true
}

func (c *commandContext) close() {
	if c == nil {
		return
	}
	if c.store != nil {
		_ = c.store.Close()
		c.store = nil
	}
}

// loadCAs loads every stored CA certificate and registers its identity so
// records can be resolved by store id.
func (a *app) loadCAs(context *commandContext) bool {
	configs, err := context.store.ListCAConfigs()
	if err != nil {
		a.errorf("cannot list CA configurations")
		return false
	}
	if len(configs) == 0 {
		return true
	}
	for index := range configs {
		source := &configs[index]
		if source.Name == "" || len(source.CACert) == 0 {
			a.errorf("CA %d has no name or certificate", index)
			return false
		}
		loaded, err := ca.ParseIdentity(source.CACert, source.Name)
		if err != nil {
			a.errorf("cannot load CA certificate for %s: %v", source.Name, err)
			return false
		}
		storeID, err := core.RegisterCAIdentity(context.store, loaded)
		if err != nil {
			a.errorf("cannot register CA %s in the store", source.Name)
			return false
		}
		context.loaded = append(context.loaded, loadedCA{
			name:    source.Name,
			ca:      loaded,
			storeID: storeID,
		})
	}
	return true
}

// findLoadedCA returns the loaded CA with the given configuration name.
func (c *commandContext) findLoadedCA(name string) *loadedCA {
	for index := range c.loaded {
		if c.loaded[index].name == name {
			return &c.loaded[index]
		}
	}
	return nil
}

// findLoadedCAByID returns the loaded CA whose store identity is id.
func (c *commandContext) findLoadedCAByID(id int64) *loadedCA {
	for index := range c.loaded {
		if c.loaded[index].storeID == id {
			return &c.loaded[index]
		}
	}
	return nil
}

// underlyingError drops an *os.PathError wrapper so the CLI can print the
// system message without repeating the path.
func underlyingError(err error) error {
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}

func readFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %v", path, underlyingError(err))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, underlyingError(err))
	}
	size := info.Size()
	if size <= 0 || size > math.MaxInt32 {
		return nil, fmt.Errorf("invalid file size for %s", path)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, fmt.Errorf("cannot read %s", path)
	}
	return data, nil
}

// readFileOrReport reads a file, reporting the error with the CLI prefix.
func (a *app) readFileOrReport(path string) ([]byte, bool) {
	data, err := readFile(path)
	if err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	return data, true
}

func (a *app) writeFileOrReport(path string, data []byte) bool {
	if err := fileutil.WriteFileAtomic(path, data, 0o644); err != nil {
		if fileutil.Installed(err) {
			// The file is visible; only the directory sync failed.  Treat the
			// write as successful so a related store record is not rolled back.
			a.warnf("wrote %s but could not sync its directory: %v", path, err)
			return true
		}
		a.errorf("cannot write %s: %v", path, err)
		return false
	}
	return true
}

func parseInt64(text string) (int64, bool) {
	if text == "" {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func parseUint32Optional(text string) (uint32, bool) {
	if text == "" {
		return 0, true
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || value > 0xffffffff {
		return 0, false
	}
	return uint32(value), true
}

func parseBoolText(text string) (bool, bool) {
	switch strings.ToLower(text) {
	case "true", "yes", "1":
		return true, true
	case "false", "no", "0":
		return false, true
	}
	return false, false
}

func parseValidityDays(text string) (uint32, bool) {
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value <= 0 || value > int64(cert.MaxValidityDays) {
		return 0, false
	}
	return uint32(value), true
}

func parseSerialText(text string) ([]byte, bool) {
	serial, err := x509util.ParseSerialHex(text)
	if err != nil {
		return nil, false
	}
	// Reject values the certificate builder or store would refuse, so a bad
	// --serial is reported as invalid input rather than as a store failure.
	if err := x509util.ValidateSerial(serial); err != nil {
		return nil, false
	}
	return serial, true
}

// warnDeprecatedDigest warns when a requested signing digest is one that
// modern X.509 validators reject.
func (a *app) warnDeprecatedDigest(digest x509util.Digest, option string) {
	if digest == x509util.SHA1 {
		a.warnf("%s selects SHA-1; modern X.509 validators reject SHA-1 certificate signatures", option)
	}
}

// publishCACertificateFile writes one CA's DER certificate to
// <directory>/<name>.crt, matching the server's publication layout.  An empty
// directory or certificate is a no-op.
func publishCACertificateFile(directory, name string, der []byte) error {
	if directory == "" || len(der) == 0 {
		return nil
	}
	return core.PublishCACertificateFile(directory, name, der)
}

// publishCACertificateIfConfigured publishes a CA certificate when
// --cacerts-publish-path was given.  A publication failure is a warning: the
// CA itself was stored successfully.
func (a *app) publishCACertificateIfConfigured(cfg *config.Config, name string, der []byte) {
	if cfg == nil || cfg.CACertsPublishPath == "" {
		return
	}
	if err := publishCACertificateFile(cfg.CACertsPublishPath, name, der); err != nil {
		if fileutil.Installed(err) {
			a.warnf("published the CA certificate but could not sync its directory: %v", err)
			return
		}
		a.warnf("cannot publish the CA certificate: %v", err)
	}
}

func parseCAID(text string) (int64, bool) {
	value, ok := parseInt64(text)
	if !ok || value <= 0 {
		return 0, false
	}
	return value, true
}

func bytesToHex(data []byte) string {
	return x509util.SerialHex(data)
}

// hsmStatusName maps an HSM error to the C API's stable status spelling.
func hsmStatusName(err error) string {
	switch {
	case errors.Is(err, hsm.ErrArgument):
		return "HSM_ERR_ARGUMENT"
	case errors.Is(err, hsm.ErrModule):
		return "HSM_ERR_MODULE_INIT"
	case errors.Is(err, hsm.ErrTokenNotFound):
		return "HSM_ERR_TOKEN_NOT_FOUND"
	case errors.Is(err, hsm.ErrPIN):
		return "HSM_ERR_PIN_INCORRECT"
	case errors.Is(err, hsm.ErrNotLoggedIn):
		return "HSM_ERR_TOKEN_NOT_LOGGED_IN"
	case errors.Is(err, hsm.ErrObjectNotFound):
		return "HSM_ERR_OBJECT_NOT_FOUND"
	case errors.Is(err, hsm.ErrDuplicate):
		return "HSM_ERR_DUPLICATE"
	case errors.Is(err, hsm.ErrMechanism):
		return "HSM_ERR_MECHANISM"
	case errors.Is(err, hsm.ErrSign):
		return "HSM_ERR_SIGN"
	case errors.Is(err, hsm.ErrVerify):
		return "HSM_ERR_VERIFY"
	}
	return "HSM_ERR_INTERNAL"
}

func (a *app) hsmLog(what string, err error) {
	a.errorf("%s failed: %s: %v", what, hsmStatusName(err), err)
}

// hsmSessions owns the HSM manager used by one command and opens tokens on
// demand.  Tokens are cached by provider and label by the manager.
type hsmSessions struct {
	app     *app
	cfg     *config.Config
	manager *hsm.Manager
}

func (a *app) newHSMSessions(cfg *config.Config) *hsmSessions {
	return &hsmSessions{app: a, cfg: cfg, manager: core.NewHSMManager(cfg)}
}

func (s *hsmSessions) close() {
	if s != nil && s.manager != nil {
		s.manager.Close()
		s.manager = nil
	}
}

func (s *hsmSessions) openProvider(providerName, tokenLabel, pin string) (*hsm.Token, bool) {
	provider := s.cfg.FindHSMProvider(providerName)
	if provider == nil {
		s.app.errorf("unknown HSM provider: %s", providerName)
		return nil, false
	}
	if provider.Library == "" {
		s.app.errorf("HSM provider has no library path")
		return nil, false
	}
	token, err := s.manager.OpenToken(providerName, tokenLabel, pin)
	if err != nil {
		what := "hsm_token_open"
		if errors.Is(err, hsm.ErrPIN) {
			what = "hsm_token_login"
		}
		s.app.hsmLog(what, err)
		return nil, false
	}
	return token, true
}

func (s *hsmSessions) openKey(key hsmKey) (*hsm.Token, bool) {
	return s.openProvider(key.provider, key.token, key.pin)
}

// parseURIForCA parses a key URI, resolves its PIN and provider, and returns
// the location used by the HSM helpers.
func (a *app) parseURIForCA(cfg *config.Config, text, option string) (hsmKey, bool) {
	uri, err := pkcs11uri.Parse(text)
	if err != nil {
		a.errorf("%v", err)
		return hsmKey{}, false
	}
	pin, err := uri.ResolvePIN()
	if err != nil {
		a.errorf("%v", err)
		return hsmKey{}, false
	}
	if err := cfg.ResolveProvider(uri, option); err != nil {
		a.errorf("%v", err)
		return hsmKey{}, false
	}
	return hsmKey{
		provider: uri.Provider,
		token:    uri.Token,
		pin:      pin,
		label:    uri.Object,
	}, true
}

func (a *app) generateKeyPair(cfg *config.Config, key hsmKey, keyType string, rsaBits uint32, ecCurve string) bool {
	if cfg == nil || key.provider == "" || key.token == "" || key.pin == "" ||
		key.label == "" || keyType == "" {
		a.errorf("missing key generation parameter")
		return false
	}
	if cfg.FindHSMProvider(key.provider) == nil {
		a.errorf("unknown HSM provider: %s", key.provider)
		return false
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openKey(key)
	if !ok {
		return false
	}

	var err error
	keyKind, parameterSet, ok := hsm.ParseKeyTypeAndParameter(strings.ToLower(keyType))
	if !ok {
		a.errorf("invalid --key-type: %s", keyType)
		return false
	}
	switch keyKind {
	case hsm.KeyRSA:
		err = token.GenerateRSA(int(rsaBits), key.label)
	case hsm.KeyEC:
		curve := hsm.CurveP256
		if ecCurve != "" {
			parsed, ok := hsm.ParseCurve(strings.ToLower(ecCurve))
			if !ok {
				a.errorf("invalid --ec-curve: %s", ecCurve)
				return false
			}
			curve = parsed
		}
		err = token.GenerateEC(curve, key.label)
	case hsm.KeyMLDSA:
		err = token.GenerateMLDSA(parameterSet, key.label)
	}
	if err != nil {
		a.hsmLog("hsm_generate_key_pair", err)
		return false
	}
	return true
}

func (a *app) deleteKeyPair(cfg *config.Config, key hsmKey) bool {
	if cfg == nil || key.provider == "" || key.token == "" || key.pin == "" || key.label == "" {
		a.errorf("missing key deletion parameter")
		return false
	}
	if cfg.FindHSMProvider(key.provider) == nil {
		a.errorf("unknown HSM provider: %s", key.provider)
		return false
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openKey(key)
	if !ok {
		return false
	}
	if err := token.DeleteKeyPair(key.label); err != nil {
		a.hsmLog("hsm_delete_key_pair", err)
		return false
	}
	return true
}

const keyMatchChallenge = "AnyCA key/certificate consistency check"

func (a *app) keyMatchesCertificate(cfg *config.Config, key hsmKey, certificate *x509.Certificate, what string) bool {
	if cfg == nil || certificate == nil || key.provider == "" || key.token == "" ||
		key.pin == "" || key.label == "" {
		a.errorf("missing key/certificate parameter")
		return false
	}
	if what == "" {
		what = "HSM"
	}
	if cfg.FindHSMProvider(key.provider) == nil {
		a.errorf("unknown HSM provider: %s", key.provider)
		return false
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openKey(key)
	if !ok {
		return false
	}
	if err := core.KeyMatchesCertificate(token, key.label, certificate, keyMatchChallenge); err != nil {
		var signError *core.SignError
		switch {
		case errors.Is(err, core.ErrCertificateMismatch):
			a.errorf("%s key %q does not match the certificate", what, key.label)
		case errors.As(err, &signError):
			a.hsmLog("hsm_sign", err)
		default:
			a.hsmLog("hsm_get_public_key", err)
		}
		return false
	}
	return true
}

// recordedCertificate is the store identity of a recorded certificate, used
// to roll a record back when a later step fails and to report the record once
// every step has succeeded.
type recordedCertificate struct {
	caID     int64
	serial   []byte
	notAfter int64
}

func (a *app) recordIssuedCertificate(database *store.Store, caName string, caDER, certificateDER []byte) (*recordedCertificate, bool) {
	if caName == "" || len(caDER) == 0 || len(certificateDER) == 0 {
		a.errorf("cannot record the certificate: missing issuer or certificate data")
		return nil, false
	}
	issuer, err := ca.ParseIdentity(caDER, caName)
	if err != nil {
		a.errorf("cannot load the issuer certificate of CA %s: %v", caName, err)
		return nil, false
	}
	caID, err := core.RegisterCAIdentity(database, issuer)
	if err != nil {
		a.errorf("cannot register CA %s in the store", caName)
		return nil, false
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		a.errorf("cannot parse the certificate to record")
		return nil, false
	}
	serial := ca.CertificateSerial(certificate)
	notAfter := ca.CertificateNotAfter(certificate)
	record := store.Certificate{Serial: serial, NotAfter: notAfter}

	// The insert is the authoritative explicit-serial check: the earlier
	// availability probe cannot close the race between concurrent issuances.
	result := database.AddCertificate(caID, record)
	if errors.Is(result, store.ErrDuplicate) {
		a.errorf("certificate serial %s is already recorded for CA %s", bytesToHex(serial), caName)
		return nil, false
	}
	if result != nil {
		a.errorf("cannot record the issued certificate")
		return nil, false
	}
	return &recordedCertificate{
		caID:     caID,
		serial:   serial,
		notAfter: notAfter,
	}, true
}

// printRecordedCertificate reports a record only after the command's
// remaining steps have succeeded, so stdout never announces a record that a
// later rollback removes.
func (a *app) printRecordedCertificate(caName string, recorded *recordedCertificate) {
	if recorded == nil {
		return
	}
	a.printf("Recorded certificate: CA %s (id %d), serial %s, notAfter %d\n",
		caName, recorded.caID, bytesToHex(recorded.serial), recorded.notAfter)
}

func (a *app) caSelectionResolve(st *store.Store, caName, caID optionValue, allowNone bool) (string, bool) {
	if caName.given && caID.given {
		a.errorf("--ca-name and --ca-id are mutually exclusive")
		return "", false
	}
	if caName.given {
		return caName.text, true
	}
	if !caID.given {
		if !allowNone {
			a.errorf("one of --ca-name or --ca-id is required")
		}
		return "", allowNone
	}
	id, ok := parseCAID(caID.text)
	if !ok {
		a.errorf("invalid --ca-id: %s", caID.text)
		return "", false
	}
	records, err := st.ListCAs()
	if err != nil {
		a.errorf("cannot list CAs")
		return "", false
	}
	var selected *store.CARecord
	for index := range records {
		if records[index].ID == id {
			selected = &records[index]
			break
		}
	}
	if selected == nil {
		a.errorf("unknown CA id: %d", id)
		return "", false
	}
	cfg, err := st.GetCAConfig(selected.Name)
	if err != nil {
		a.errorf("unknown CA id: %d", id)
		return "", false
	}
	loaded, err := ca.ParseIdentity(cfg.CACert, cfg.Name)
	if err != nil {
		a.errorf("cannot parse the certificate of CA %s: %v", cfg.Name, err)
		return "", false
	}
	hash := loaded.SPKIHash()
	if !bytes.Equal(hash[:], selected.KeyHash[:]) {
		a.errorf("CA id %d does not match the current certificate of CA %s; use --ca-name", id, selected.Name)
		return "", false
	}
	return selected.Name, true
}

// selectLoadedCA resolves a name or id against the loaded CA list.
func (a *app) selectLoadedCA(context *commandContext, caName, caID optionValue) *loadedCA {
	if caName.given {
		loaded := context.findLoadedCA(caName.text)
		if loaded == nil {
			a.errorf("unknown CA: %s", caName.text)
		}
		return loaded
	}
	id, ok := parseCAID(caID.text)
	if !ok {
		a.errorf("invalid --ca-id: %s", caID.text)
		return nil
	}
	loaded := context.findLoadedCAByID(id)
	if loaded == nil {
		a.errorf("unknown CA id: %d", id)
	}
	return loaded
}

// matchCA finds the single loaded CA that issued certificate.
func (a *app) matchCA(context *commandContext, certificate *x509.Certificate) *loadedCA {
	var match *loadedCA
	matches := 0
	for index := range context.loaded {
		if context.loaded[index].ca.IsIssuerOf(certificate) {
			match = &context.loaded[index]
			matches++
		}
	}
	if matches == 0 {
		a.errorf("no configured CA issued this certificate")
		return nil
	}
	if matches > 1 {
		a.errorf("certificate matches multiple CAs; use --ca-name or --ca-id:")
		for index := range context.loaded {
			if context.loaded[index].ca.IsIssuerOf(certificate) {
				fmt.Fprintf(a.stderr, "  %s\n", context.loaded[index].name)
			}
		}
		return nil
	}
	return match
}

// loadCertificatePath loads a DER certificate, matching the C CLI's DER-only
// certificate inputs.
func loadCertificatePath(path string) (*x509.Certificate, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, errors.New("cannot parse certificate")
	}
	return certificate, nil
}

func (a *app) loadCertificateFileReport(path string) (*x509.Certificate, bool) {
	certificate, err := loadCertificatePath(path)
	if err != nil {
		a.errorf("cannot load certificate: %s", path)
		return nil, false
	}
	return certificate, true
}

// readDERCertificate reads and parses a DER-only certificate, as used by ca
// import and ca update --in.
func (a *app) readDERCertificate(path, what string) ([]byte, bool) {
	data, ok := a.readFileOrReport(path)
	if !ok {
		return nil, false
	}
	if _, err := x509.ParseCertificate(data); err != nil {
		a.errorf("cannot parse %s: %s", what, path)
		return nil, false
	}
	return data, true
}

// defaultCASubject builds CN=<name> with the escaping used by ca create.
// RFC 4514 requires escaping a leading '#' and leading or trailing spaces in
// addition to the special characters.
func defaultCASubject(name string) string {
	const special = ",+\"\\<>;="
	first, last := 0, len(name)-1
	for first < len(name) && name[first] == ' ' {
		first++
	}
	for last >= 0 && name[last] == ' ' {
		last--
	}
	var builder strings.Builder
	builder.WriteString("CN=")
	for index := 0; index < len(name); index++ {
		c := name[index]
		if strings.IndexByte(special, c) >= 0 ||
			(index == 0 && c == '#') ||
			(c == ' ' && (index < first || index > last)) {
			builder.WriteByte('\\')
		}
		builder.WriteByte(c)
	}
	return builder.String()
}
