/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package config loads the AnyCA YAML files that hold HSM providers,
// certificate profiles and server settings.  Database paths come from the
// command line.  It also matches PKCS #11 URIs against the configured HSM
// providers.
//
// The loader is intentionally strict: it rejects unknown keys, duplicate
// keys, YAML aliases, deeply nested documents and files larger than one
// mebibyte.  These limits keep a small configuration from expanding into an
// arbitrarily large parse tree.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxFileSize = 1024 * 1024
	maxDepth    = 64
)

// StoreConfig holds the SQLite database path supplied by --database.
type StoreConfig struct {
	Path string
}

// HTTPConfig is the "http" section.
type HTTPConfig struct {
	Address           string
	Port              uint16
	MaxConnections    uint32
	RequestsPerSecond uint32
	RequestBurst      uint32
	// TLSCertFile and TLSKeyFile enable native TLS when both are set.
	TLSCertFile string
	TLSKeyFile  string
	// TrustedProxies lists the addresses or CIDR prefixes whose
	// X-Forwarded-For header is honoured for per-client rate limiting.
	TrustedProxies []string
}

// HSMProvider is one "hsm_providers" entry.
type HSMProvider struct {
	Name    string
	Library string
	Model   string
	Serial  string
}

// PolicyCPS is one "certificate_profiles[].policy.cps[]" entry.
type PolicyCPS struct {
	OID string
	URI string
}

// CertificateUsage is the optional "usage" part of a certificate profile.
// When the part is present, BasicUsages adds the keyUsage extension and
// EnhancedUsageOIDs adds the extendedKeyUsage extension.
type CertificateUsage struct {
	BasicUsages       []string
	EnhancedUsageOIDs []string
}

// TemplateAIA holds the authorityInfoAccess URIs of a template.
type TemplateAIA struct {
	IssuerURIs []string
	OCSPURIs   []string
}

// CertificateTemplate is the optional "template" part of a certificate
// profile.  AIA adds the authorityInfoAccess extension and CRLURIs adds the
// cRLDistributionPoints extension.
type CertificateTemplate struct {
	AIA     TemplateAIA
	CRLURIs []string
}

// CertificatePolicy is the optional "policy" part of a certificate profile.
// CPS adds the certificatePolicies extension.
type CertificatePolicy struct {
	CPS []PolicyCPS
}

// CertificateProfile names one "certificate_profiles" entry.  Every part is
// optional: the extensions are added only for the parts that are present.
type CertificateProfile struct {
	Name     string
	Usage    *CertificateUsage
	Policy   *CertificatePolicy
	Template *CertificateTemplate
	// SubjectKeyIdentifier and AuthorityKeyIdentifier switch the
	// subjectKeyIdentifier and authorityKeyIdentifier extensions.  Nil means
	// the default, true.
	SubjectKeyIdentifier   *bool
	AuthorityKeyIdentifier *bool
}

// IncludesSubjectKeyIdentifier reports whether the profile adds the
// subjectKeyIdentifier extension.  An unset switch, and a nil profile,
// default to true.
func (p *CertificateProfile) IncludesSubjectKeyIdentifier() bool {
	return p == nil || p.SubjectKeyIdentifier == nil || *p.SubjectKeyIdentifier
}

// IncludesAuthorityKeyIdentifier reports whether the profile adds the
// authorityKeyIdentifier extension.  An unset switch, and a nil profile,
// default to true.
func (p *CertificateProfile) IncludesAuthorityKeyIdentifier() bool {
	return p == nil || p.AuthorityKeyIdentifier == nil || *p.AuthorityKeyIdentifier
}

// Config is the in-memory configuration shared by the CLI, GUI and server.
// Its sources are explicit command-line paths rather than one shared YAML
// file: HSM providers and certificate profiles come from their own files,
// the store path comes from --database, and the server's HTTP section and
// publish directories come from its server file.
type Config struct {
	Store              StoreConfig
	HTTP               HTTPConfig
	CRLPublicPath      string
	CACertsPublishPath string
	// HSMProviders is loaded from the file named by --hsm-config.
	HSMProviders []HSMProvider
	// CertificateProfiles is loaded from the file named by --profile.  The
	// file is optional; commands that select a profile fail when it is not
	// configured.
	CertificateProfiles []CertificateProfile
}

// FindHSMProvider returns the hsm_providers entry with the given name, or nil.
func (c *Config) FindHSMProvider(name string) *HSMProvider {
	if c == nil || name == "" {
		return nil
	}
	for i := range c.HSMProviders {
		if c.HSMProviders[i].Name == name {
			return &c.HSMProviders[i]
		}
	}
	return nil
}

// FindCertificateProfile returns the certificate_profiles entry with the
// given name, or nil.
func (c *Config) FindCertificateProfile(name string) *CertificateProfile {
	if c == nil || name == "" {
		return nil
	}
	for i := range c.CertificateProfiles {
		if c.CertificateProfiles[i].Name == name {
			return &c.CertificateProfiles[i]
		}
	}
	return nil
}

// Error is a configuration parse or validation error with a source position.
type Error struct {
	Path    string
	Line    int
	Column  int
	Message string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d:%d: %s", e.Path, e.Line, e.Column, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Path, e.Message)
}

// Load reads the HSM provider file at hsmConfigPath and, when profilePath is
// not empty, the certificate profile file.  databasePath is stored in the
// returned configuration; commands that need the database validate that it
// is not empty.  Paths are resolved exactly as supplied.
func Load(databasePath, hsmConfigPath, profilePath string) (*Config, error) {
	if hsmConfigPath == "" {
		return nil, errors.New("an HSM provider configuration file is required")
	}
	providers, err := LoadHSMProviders(hsmConfigPath)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Store:        StoreConfig{Path: databasePath},
		HSMProviders: providers,
	}
	if profilePath != "" {
		profiles, err := LoadCertificateProfiles(profilePath)
		if err != nil {
			return nil, err
		}
		cfg.CertificateProfiles = profiles
	}
	return cfg, nil
}

// LoadHSMProviders reads an HSM provider file.  The file has a single
// top-level key, hsm_providers, and is held to the same strict parsing rules
// as the other AnyCA YAML files.
func LoadHSMProviders(path string) ([]HSMProvider, error) {
	root, err := readDocument(path)
	if err != nil {
		return nil, err
	}
	l := &loader{path: path}
	if err := l.expectMapping(root, "the HSM provider document"); err != nil {
		return nil, err
	}
	if err := l.checkKeys(root, "hsm_providers"); err != nil {
		return nil, err
	}
	value, found, err := l.lookup(root, "hsm_providers")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, l.errorAt(root, "missing required key 'hsm_providers'")
	}
	var providers []HSMProvider
	if err := l.parseMappingSequence(value, "hsm_providers", 1, func(n *yaml.Node) error {
		var provider HSMProvider
		if err := l.parseHSMProvider(n, &provider); err != nil {
			return err
		}
		providers = append(providers, provider)
		return nil
	}); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(providers))
	for i := range providers {
		names = append(names, providers[i].Name)
	}
	if err := checkUniqueNames("hsm_providers", names, path); err != nil {
		return nil, err
	}
	return providers, nil
}

// LoadCertificateProfiles reads a certificate profile file.  The file has a
// single top-level key, certificate_profiles, and is held to the same strict
// parsing rules as the other AnyCA YAML files.
func LoadCertificateProfiles(path string) ([]CertificateProfile, error) {
	root, err := readDocument(path)
	if err != nil {
		return nil, err
	}
	l := &loader{path: path}
	if err := l.expectMapping(root, "the certificate profile document"); err != nil {
		return nil, err
	}
	if err := l.checkKeys(root, "certificate_profiles"); err != nil {
		return nil, err
	}
	value, found, err := l.lookup(root, "certificate_profiles")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, l.errorAt(root, "missing required key 'certificate_profiles'")
	}
	var profiles []CertificateProfile
	if err := l.parseMappingSequence(value, "certificate_profiles", 0, func(n *yaml.Node) error {
		var profile CertificateProfile
		if err := l.parseProfile(n, &profile); err != nil {
			return err
		}
		profiles = append(profiles, profile)
		return nil
	}); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(profiles))
	for i := range profiles {
		names = append(names, profiles[i].Name)
	}
	if err := checkUniqueNames("certificate_profiles", names, path); err != nil {
		return nil, err
	}
	return profiles, nil
}

type serverConfig struct {
	HTTP               HTTPConfig
	CRLPublicPath      string
	CACertsPublishPath string
}

// LoadServer reads the HSM provider file and the server file at
// serverConfigPath, and returns the combined configuration.  The server file
// carries the required http section plus the optional publish directories.
func LoadServer(databasePath, hsmConfigPath, serverConfigPath string) (*Config, error) {
	if serverConfigPath == "" {
		return nil, errors.New("a server configuration file is required")
	}
	cfg, err := Load(databasePath, hsmConfigPath, "")
	if err != nil {
		return nil, err
	}
	server, err := loadServerConfig(serverConfigPath)
	if err != nil {
		return nil, err
	}
	cfg.HTTP = server.HTTP
	cfg.CRLPublicPath = server.CRLPublicPath
	cfg.CACertsPublishPath = server.CACertsPublishPath
	return cfg, nil
}

func loadServerConfig(path string) (*serverConfig, error) {
	root, err := readDocument(path)
	if err != nil {
		return nil, err
	}
	l := &loader{path: path}
	if err := l.expectMapping(root, "the server configuration document"); err != nil {
		return nil, err
	}
	// Reject shared sections and typos before reporting a missing http
	// section, so a misplaced store block is diagnosed as such.
	if err := l.checkKeys(root, "http", "crl_publish_path", "cacerts_publish_path"); err != nil {
		return nil, err
	}
	value, found, err := l.lookup(root, "http")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, l.errorAt(root, "missing required key 'http'")
	}
	if err := l.expectMapping(value, "'http'"); err != nil {
		return nil, err
	}
	server := &serverConfig{}
	if err := l.parseHTTP(value, &server.HTTP); err != nil {
		return nil, err
	}
	if value, found, err = l.lookup(root, "crl_publish_path"); err != nil {
		return nil, err
	} else if found && !isNull(value) {
		server.CRLPublicPath, err = l.parseString(value, "crl_publish_path", 0, true)
		if err != nil {
			return nil, err
		}
	}
	if value, found, err = l.lookup(root, "cacerts_publish_path"); err != nil {
		return nil, err
	} else if found && !isNull(value) {
		server.CACertsPublishPath, err = l.parseString(value, "cacerts_publish_path", 0, true)
		if err != nil {
			return nil, err
		}
	}
	return server, nil
}

// readDocument reads one YAML document with the strict limits shared by every
// configuration loader.
func readDocument(path string) (*yaml.Node, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open configuration file %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("cannot open configuration file %s: is a directory", path)
	}
	if info.Size() > maxFileSize {
		return nil, &Error{Path: path, Message: fmt.Sprintf("configuration file exceeds %d bytes", maxFileSize)}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open configuration file %s: %w", path, err)
	}
	if len(data) > maxFileSize {
		return nil, &Error{Path: path, Message: fmt.Sprintf("configuration file exceeds %d bytes", maxFileSize)}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &Error{Path: path, Message: fmt.Sprintf("configuration file %s is empty", path)}
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &Error{Path: path, Message: fmt.Sprintf("configuration file %s is empty", path)}
		}
		return nil, &Error{Path: path, Message: "cannot parse YAML: " + err.Error()}
	}
	// Reject a second document.
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, &Error{Path: path, Message: "multiple YAML documents are not supported"}
	} else if !errors.Is(err, io.EOF) {
		return nil, &Error{Path: path, Message: "cannot parse the YAML stream: " + err.Error()}
	}

	root := &doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return nil, &Error{Path: path, Message: fmt.Sprintf("configuration file %s is empty", path)}
		}
		root = root.Content[0]
	}
	if err := checkDepth(root, 0, path); err != nil {
		return nil, err
	}
	if err := rejectAliases(root, path); err != nil {
		return nil, err
	}
	return root, nil
}

func checkUniqueNames(section string, names []string, path string) error {
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, exists := seen[name]; exists {
			return &Error{Path: path, Message: fmt.Sprintf("duplicate %s name %q", section, name)}
		}
		seen[name] = struct{}{}
	}
	return nil
}

type loader struct {
	path string
}

func (l *loader) errorAt(node *yaml.Node, format string, args ...any) error {
	e := &Error{Path: l.path, Message: fmt.Sprintf(format, args...)}
	if node != nil {
		e.Line = node.Line
		e.Column = node.Column
	}
	return e
}

func checkDepth(node *yaml.Node, depth int, path string) error {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		depth++
		if depth > maxDepth {
			return &Error{Path: path, Message: fmt.Sprintf("YAML nesting exceeds %d levels", maxDepth)}
		}
	}
	for _, child := range node.Content {
		if err := checkDepth(child, depth, path); err != nil {
			return err
		}
	}
	return nil
}

func rejectAliases(node *yaml.Node, path string) error {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode {
		return &Error{Path: path, Message: "YAML aliases are not supported"}
	}
	for _, child := range node.Content {
		if err := rejectAliases(child, path); err != nil {
			return err
		}
	}
	return nil
}

func isScalar(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode
}

func isNull(node *yaml.Node) bool {
	return isScalar(node) && node.Tag == "!!null" && node.Style == 0
}

// lookup finds key in a mapping, rejecting duplicate and non-scalar keys.
func (l *loader) lookup(mapping *yaml.Node, key string) (*yaml.Node, bool, error) {
	var found *yaml.Node
	seen := false
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		keyNode := mapping.Content[i]
		valueNode := mapping.Content[i+1]
		if !isScalar(keyNode) {
			return nil, false, l.errorAt(keyNode, "mapping keys must be scalars")
		}
		if keyNode.Value != key {
			continue
		}
		if seen {
			return nil, false, l.errorAt(keyNode, "duplicate key '%s'", key)
		}
		seen = true
		found = valueNode
	}
	return found, seen, nil
}

func (l *loader) checkKeys(mapping *yaml.Node, keys ...string) error {
	allowed := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		allowed[k] = struct{}{}
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		keyNode := mapping.Content[i]
		if !isScalar(keyNode) {
			return l.errorAt(keyNode, "mapping keys must be scalars")
		}
		if _, ok := allowed[keyNode.Value]; !ok {
			return l.errorAt(keyNode, "unknown key '%s'", keyNode.Value)
		}
	}
	return nil
}

func (l *loader) expectMapping(node *yaml.Node, what string) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return l.errorAt(node, "%s must be a mapping", what)
	}
	return nil
}

func (l *loader) parseString(node *yaml.Node, what string, minLength int, optional bool) (string, error) {
	if node == nil {
		return "", nil
	}
	if !isScalar(node) {
		return "", l.errorAt(node, "%s must be a string", what)
	}
	if isNull(node) {
		if optional {
			return "", nil
		}
		return "", l.errorAt(node, "%s must not be null or empty", what)
	}
	if node.Tag != "!!str" {
		return "", l.errorAt(node, "%s must be a string", what)
	}
	value := node.Value
	if len(value) < minLength {
		return "", l.errorAt(node, "%s must not be empty", what)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return "", l.errorAt(node, "%s must not contain NUL bytes", what)
	}
	return value, nil
}

func (l *loader) parseBool(node *yaml.Node, what string) (bool, error) {
	if node == nil || !isScalar(node) || node.Tag != "!!bool" {
		return false, l.errorAt(node, "%s must be a boolean", what)
	}
	var value bool
	if err := node.Decode(&value); err != nil {
		return false, l.errorAt(node, "%s must be a boolean", what)
	}
	return value, nil
}

func (l *loader) parseUint(node *yaml.Node, what string, maximum uint64, optional bool) (uint64, error) {
	if node == nil {
		return 0, nil
	}
	if !isScalar(node) {
		return 0, l.errorAt(node, "%s must be an integer", what)
	}
	if isNull(node) {
		if optional {
			return 0, nil
		}
		return 0, l.errorAt(node, "%s must be an integer", what)
	}
	text := node.Value
	if text == "" {
		return 0, l.errorAt(node, "%s must be an integer", what)
	}
	var parsed uint64
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c < '0' || c > '9' {
			return 0, l.errorAt(node, "%s must be a non-negative integer", what)
		}
		digit := uint64(c - '0')
		if parsed > (maximum-digit)/10 {
			return 0, l.errorAt(node, "%s is out of range", what)
		}
		parsed = parsed*10 + digit
	}
	return parsed, nil
}

func (l *loader) parseStringSequence(node *yaml.Node, what string, minimum int, optional bool) ([]string, error) {
	if node == nil {
		return nil, nil
	}
	if optional && isNull(node) {
		return nil, nil
	}
	if node.Kind != yaml.SequenceNode {
		return nil, l.errorAt(node, "%s must be a sequence", what)
	}
	if len(node.Content) < minimum {
		return nil, l.errorAt(node, "%s must contain at least %d entries", what, minimum)
	}
	items := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		value, err := l.parseString(item, what, 1, false)
		if err != nil {
			return nil, err
		}
		items = append(items, value)
	}
	return items, nil
}

type elementParser func(*yaml.Node) error

func (l *loader) parseMappingSequence(node *yaml.Node, what string, minimum int, parse elementParser) error {
	if node == nil {
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return l.errorAt(node, "%s must be a sequence", what)
	}
	if len(node.Content) < minimum {
		return l.errorAt(node, "%s must contain at least %d entries", what, minimum)
	}
	for i, item := range node.Content {
		if item == nil || item.Kind != yaml.MappingNode {
			return l.errorAt(item, "%s[%d] must be a mapping", what, i)
		}
		if err := parse(item); err != nil {
			return err
		}
	}
	return nil
}

func (l *loader) parseHTTP(mapping *yaml.Node, http *HTTPConfig) error {
	value, found, err := l.lookup(mapping, "address")
	if err != nil {
		return err
	}
	if !found {
		return l.errorAt(mapping, "missing required key 'http.address'")
	}
	http.Address, err = l.parseString(value, "http.address", 1, false)
	if err != nil {
		return err
	}

	value, found, err = l.lookup(mapping, "port")
	if err != nil {
		return err
	}
	if !found {
		return l.errorAt(mapping, "missing required key 'http.port'")
	}
	number, err := l.parseUint(value, "http.port", 65535, false)
	if err != nil {
		return err
	}
	if number == 0 {
		return l.errorAt(value, "http.port must be between 1 and 65535")
	}
	http.Port = uint16(number)

	if value, found, err = l.lookup(mapping, "max_connections"); err != nil {
		return err
	} else if found {
		number, err = l.parseUint(value, "http.max_connections", 1<<32-1, true)
		if err != nil {
			return err
		}
		http.MaxConnections = uint32(number)
	}

	if value, found, err = l.lookup(mapping, "requests_per_second"); err != nil {
		return err
	} else if found {
		number, err = l.parseUint(value, "http.requests_per_second", 1<<32-1, true)
		if err != nil {
			return err
		}
		http.RequestsPerSecond = uint32(number)
	}

	if value, found, err = l.lookup(mapping, "request_burst"); err != nil {
		return err
	} else if found {
		number, err = l.parseUint(value, "http.request_burst", 1<<32-1, true)
		if err != nil {
			return err
		}
		http.RequestBurst = uint32(number)
	}

	if value, found, err = l.lookup(mapping, "tls_cert_file"); err != nil {
		return err
	} else if found {
		http.TLSCertFile, err = l.parseString(value, "http.tls_cert_file", 1, true)
		if err != nil {
			return err
		}
	}

	if value, found, err = l.lookup(mapping, "tls_key_file"); err != nil {
		return err
	} else if found {
		http.TLSKeyFile, err = l.parseString(value, "http.tls_key_file", 1, true)
		if err != nil {
			return err
		}
	}
	if (http.TLSCertFile == "") != (http.TLSKeyFile == "") {
		return l.errorAt(mapping, "http.tls_cert_file and http.tls_key_file must be set together")
	}

	if value, found, err = l.lookup(mapping, "trusted_proxies"); err != nil {
		return err
	} else if found {
		http.TrustedProxies, err = l.parseStringSequence(value, "http.trusted_proxies", 0, true)
		if err != nil {
			return err
		}
	}

	return l.checkKeys(mapping, "address", "port", "max_connections",
		"requests_per_second", "request_burst", "tls_cert_file", "tls_key_file",
		"trusted_proxies")
}

func (l *loader) parseHSMProvider(mapping *yaml.Node, element any) error {
	provider := element.(*HSMProvider)
	value, found, err := l.lookup(mapping, "name")
	if err != nil {
		return err
	}
	if !found {
		return l.errorAt(mapping, "missing required key 'hsm_providers[].name'")
	}
	provider.Name, err = l.parseString(value, "hsm_providers[].name", 1, false)
	if err != nil {
		return err
	}
	value, found, err = l.lookup(mapping, "library")
	if err != nil {
		return err
	}
	if !found {
		return l.errorAt(mapping, "missing required key 'hsm_providers[].library'")
	}
	provider.Library, err = l.parseString(value, "hsm_providers[].library", 1, false)
	if err != nil {
		return err
	}
	if value, found, err = l.lookup(mapping, "model"); err != nil {
		return err
	} else if found {
		provider.Model, err = l.parseString(value, "hsm_providers[].model", 1, true)
		if err != nil {
			return err
		}
	}
	if value, found, err = l.lookup(mapping, "serial"); err != nil {
		return err
	} else if found {
		provider.Serial, err = l.parseString(value, "hsm_providers[].serial", 1, true)
		if err != nil {
			return err
		}
	}
	return l.checkKeys(mapping, "name", "library", "model", "serial")
}

func (l *loader) parseProfile(mapping *yaml.Node, profile *CertificateProfile) error {
	value, found, err := l.lookup(mapping, "name")
	if err != nil {
		return err
	}
	if !found {
		return l.errorAt(mapping, "missing required key 'certificate_profiles[].name'")
	}
	profile.Name, err = l.parseString(value, "certificate_profiles[].name", 1, false)
	if err != nil {
		return err
	}
	if value, found, err = l.lookup(mapping, "usage"); err != nil {
		return err
	} else if found && !isNull(value) {
		if err := l.expectMapping(value, "'certificate_profiles[].usage'"); err != nil {
			return err
		}
		usage := &CertificateUsage{}
		if err := l.parseProfileUsage(value, usage); err != nil {
			return err
		}
		profile.Usage = usage
	}
	if value, found, err = l.lookup(mapping, "policy"); err != nil {
		return err
	} else if found && !isNull(value) {
		if err := l.expectMapping(value, "'certificate_profiles[].policy'"); err != nil {
			return err
		}
		policy := &CertificatePolicy{}
		if err := l.parseProfilePolicy(value, policy); err != nil {
			return err
		}
		profile.Policy = policy
	}
	if value, found, err = l.lookup(mapping, "template"); err != nil {
		return err
	} else if found && !isNull(value) {
		if err := l.expectMapping(value, "'certificate_profiles[].template'"); err != nil {
			return err
		}
		template := &CertificateTemplate{}
		if err := l.parseProfileTemplate(value, template); err != nil {
			return err
		}
		profile.Template = template
	}
	if value, found, err = l.lookup(mapping, "subject_key_identifier"); err != nil {
		return err
	} else if found && !isNull(value) {
		enabled, err := l.parseBool(value, "certificate_profiles[].subject_key_identifier")
		if err != nil {
			return err
		}
		profile.SubjectKeyIdentifier = &enabled
	}
	if value, found, err = l.lookup(mapping, "authority_key_identifier"); err != nil {
		return err
	} else if found && !isNull(value) {
		enabled, err := l.parseBool(value, "certificate_profiles[].authority_key_identifier")
		if err != nil {
			return err
		}
		profile.AuthorityKeyIdentifier = &enabled
	}
	return l.checkKeys(mapping, "name", "usage", "policy", "template",
		"subject_key_identifier", "authority_key_identifier")
}

func (l *loader) parseProfileUsage(mapping *yaml.Node, usage *CertificateUsage) error {
	value, found, err := l.lookup(mapping, "basic_usages")
	if err != nil {
		return err
	}
	if found && !isNull(value) {
		usage.BasicUsages, err = l.parseStringSequence(value, "certificate_profiles[].usage.basic_usages", 0, true)
		if err != nil {
			return err
		}
	}
	if value, found, err = l.lookup(mapping, "enhanced_usage_oids"); err != nil {
		return err
	} else if found && !isNull(value) {
		usage.EnhancedUsageOIDs, err = l.parseStringSequence(value, "certificate_profiles[].usage.enhanced_usage_oids", 0, true)
		if err != nil {
			return err
		}
	}
	return l.checkKeys(mapping, "basic_usages", "enhanced_usage_oids")
}

func (l *loader) parseProfilePolicy(mapping *yaml.Node, policy *CertificatePolicy) error {
	value, found, err := l.lookup(mapping, "cps")
	if err != nil {
		return err
	}
	if found && !isNull(value) {
		if err := l.parseMappingSequence(value, "certificate_profiles[].policy.cps", 0, func(n *yaml.Node) error {
			var cps PolicyCPS
			if err := l.parseProfileCPS(n, &cps); err != nil {
				return err
			}
			policy.CPS = append(policy.CPS, cps)
			return nil
		}); err != nil {
			return err
		}
	}
	return l.checkKeys(mapping, "cps")
}

func (l *loader) parseProfileCPS(mapping *yaml.Node, cps *PolicyCPS) error {
	value, found, err := l.lookup(mapping, "oid")
	if err != nil {
		return err
	}
	if !found {
		return l.errorAt(mapping, "missing required key 'certificate_profiles[].policy.cps[].oid'")
	}
	cps.OID, err = l.parseString(value, "certificate_profiles[].policy.cps[].oid", 1, false)
	if err != nil {
		return err
	}
	if value, found, err = l.lookup(mapping, "uri"); err != nil {
		return err
	} else if found {
		cps.URI, err = l.parseString(value, "certificate_profiles[].policy.cps[].uri", 1, true)
		if err != nil {
			return err
		}
	}
	return l.checkKeys(mapping, "oid", "uri")
}

func (l *loader) parseProfileTemplate(mapping *yaml.Node, template *CertificateTemplate) error {
	value, found, err := l.lookup(mapping, "aia")
	if err != nil {
		return err
	}
	if found && !isNull(value) {
		if err := l.expectMapping(value, "'certificate_profiles[].template.aia'"); err != nil {
			return err
		}
		if err := l.parseProfileAIA(value, &template.AIA); err != nil {
			return err
		}
	}
	if value, found, err = l.lookup(mapping, "crl_uris"); err != nil {
		return err
	} else if found && !isNull(value) {
		template.CRLURIs, err = l.parseStringSequence(value, "certificate_profiles[].template.crl_uris", 0, true)
		if err != nil {
			return err
		}
	}
	return l.checkKeys(mapping, "aia", "crl_uris")
}

func (l *loader) parseProfileAIA(mapping *yaml.Node, aia *TemplateAIA) error {
	var err error
	var value *yaml.Node
	var found bool
	if value, found, err = l.lookup(mapping, "issuer_uris"); err != nil {
		return err
	} else if found && !isNull(value) {
		aia.IssuerURIs, err = l.parseStringSequence(value, "certificate_profiles[].template.aia.issuer_uris", 0, true)
		if err != nil {
			return err
		}
	}
	if value, found, err = l.lookup(mapping, "ocsp_uris"); err != nil {
		return err
	} else if found && !isNull(value) {
		aia.OCSPURIs, err = l.parseStringSequence(value, "certificate_profiles[].template.aia.ocsp_uris", 0, true)
		if err != nil {
			return err
		}
	}
	return l.checkKeys(mapping, "issuer_uris", "ocsp_uris")
}
