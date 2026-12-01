/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fullHSM = `hsm_providers:
  - name: "softhsm"
    model: "SoftHSM v2"
    serial: "0123456789abcdef"
    library: "/usr/lib/softhsm/libsofthsm2.so"
`

const fullProfiles = `certificate_profiles:
  - name: "policy-only"
    policy:
      cps:
        - oid: "2.23.140.1.4.1"
          uri: "http://example.test/cps"
  - name: "ca"
    usage:
      basic_usages:
        - "digitalSignature"
        - "keyCertSign"
      enhanced_usage_oids:
        - "1.3.6.1.5.5.7.3.3"
    template:
      aia:
        issuer_uris:
          - "http://example.test/ca.crt"
        ocsp_uris:
          - "http://example.test/ocsp/ca"
      crl_uris:
        - "http://example.test/crl/ca.crl"
`

const fullServer = `http:
  address: "127.0.0.1"
  port: 8080
  max_connections: 16
  requests_per_second: 100
  request_burst: 200
  tls_cert_file: "/etc/anyca/server.crt"
  tls_key_file: "/etc/anyca/server.key"
  trusted_proxies:
    - "127.0.0.1/32"
    - "10.0.0.0/8"
crl_publish_path: "./crl"
cacerts_publish_path: "./cacerts"
`

func writeTestFiles(t *testing.T, files map[string]string, name string) string {
	t.Helper()
	dir := t.TempDir()
	for file, text := range files {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, name)
}

func requireErrorContains(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want error containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain %q", err, want)
	}
}

func TestLoad(t *testing.T) {
	hsmPath := writeTestFiles(t, map[string]string{"hsm.yaml": fullHSM}, "hsm.yaml")
	profilePath := writeTestFiles(t, map[string]string{"profiles.yaml": fullProfiles}, "profiles.yaml")

	cfg, err := Load("/var/lib/anyca/store.db", hsmPath, profilePath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Store.Path != "/var/lib/anyca/store.db" {
		t.Errorf("store path = %q", cfg.Store.Path)
	}
	if len(cfg.HSMProviders) != 1 || cfg.HSMProviders[0].Model != "SoftHSM v2" ||
		cfg.HSMProviders[0].Serial != "0123456789abcdef" {
		t.Errorf("providers = %+v", cfg.HSMProviders)
	}
	if len(cfg.CertificateProfiles) != 2 {
		t.Fatalf("profiles = %+v", cfg.CertificateProfiles)
	}
	policyOnly := cfg.FindCertificateProfile("policy-only")
	if policyOnly == nil || policyOnly.Usage != nil || policyOnly.Template != nil ||
		policyOnly.Policy == nil || len(policyOnly.Policy.CPS) != 1 ||
		policyOnly.Policy.CPS[0].OID != "2.23.140.1.4.1" ||
		policyOnly.Policy.CPS[0].URI != "http://example.test/cps" {
		t.Errorf("policy-only = %+v", policyOnly)
	}
	ca := cfg.FindCertificateProfile("ca")
	if ca == nil || ca.Usage == nil || len(ca.Usage.BasicUsages) != 2 ||
		len(ca.Usage.EnhancedUsageOIDs) != 1 || ca.Policy != nil ||
		ca.Template == nil || len(ca.Template.AIA.IssuerURIs) != 1 ||
		len(ca.Template.AIA.OCSPURIs) != 1 || len(ca.Template.CRLURIs) != 1 {
		t.Errorf("ca = %+v", ca)
	}
	if cfg.HTTP.Address != "" || cfg.CRLPublicPath != "" || cfg.CACertsPublishPath != "" {
		t.Errorf("CLI configuration populated server settings: %+v", cfg)
	}
}

func TestLoadWithoutProfile(t *testing.T) {
	hsmPath := writeTestFiles(t, map[string]string{"hsm.yaml": fullHSM}, "hsm.yaml")
	cfg, err := Load("store.db", hsmPath, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.CertificateProfiles) != 0 {
		t.Errorf("profiles = %+v", cfg.CertificateProfiles)
	}
	if cfg.Store.Path != "store.db" {
		t.Errorf("store path = %q", cfg.Store.Path)
	}

	// HSM-only commands pass no database path; Config records the empty
	// value and the command that needs the store diagnoses it.
	cfg, err = Load("", hsmPath, "")
	if err != nil {
		t.Fatalf("Load without database: %v", err)
	}
	if cfg.Store.Path != "" {
		t.Errorf("store path = %q", cfg.Store.Path)
	}
}

func TestLoadHSMProviderErrors(t *testing.T) {
	cases := []struct {
		name string
		hsm  string
		want string
	}{
		{"empty file", "\n", "empty"},
		{"unknown key", "bogus: 1\n", "unknown key 'bogus'"},
		{"server section", "http:\n  address: a\n  port: 1\n", "unknown key 'http'"},
		{"missing key", "{}\n", "missing required key 'hsm_providers'"},
		{"not a sequence", "hsm_providers: 1\n", "must be a sequence"},
		{"empty list", "hsm_providers: []\n", "must contain at least 1 entries"},
		{"entry not a mapping", "hsm_providers:\n  - 1\n", "must be a mapping"},
		{"missing name", "hsm_providers:\n  - library: l\n", "missing required key 'hsm_providers[].name'"},
		{"empty name", "hsm_providers:\n  - name: \"\"\n    library: l\n", "must not be empty"},
		{"missing library", "hsm_providers:\n  - name: p\n", "missing required key 'hsm_providers[].library'"},
		{"empty library", "hsm_providers:\n  - name: p\n    library: \"\"\n", "must not be empty"},
		{"numeric library", "hsm_providers:\n  - name: p\n    library: 42\n", "must be a string"},
		{"nul library", "hsm_providers:\n  - name: p\n    library: \"a\\0b\"\n", "NUL"},
		{"unknown provider key", "hsm_providers:\n  - name: p\n    library: l\n    bogus: 1\n", "unknown key 'bogus'"},
		{"duplicate provider name", "hsm_providers:\n  - name: p\n    library: l\n  - name: p\n    library: m\n", "duplicate hsm_providers name"},
		{"alias", "hsm_providers: &p\n  - name: p\n    library: l\nextra: *p\n", "aliases"},
		{"second document", "hsm_providers:\n  - name: p\n    library: l\n---\nhsm_providers: []\n", "multiple YAML documents"},
	}
	for _, test := range cases {
		path := writeTestFiles(t, map[string]string{"hsm.yaml": test.hsm}, "hsm.yaml")
		_, err := LoadHSMProviders(path)
		if err == nil {
			t.Errorf("%s: accepted", test.name)
			continue
		}
		if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %q does not contain %q", test.name, err, test.want)
		}
	}
}

func TestLoadProfileErrors(t *testing.T) {
	cases := []struct {
		name     string
		profiles string
		want     string
	}{
		{"empty file", "\n", "empty"},
		{"unknown key", "bogus: 1\n", "unknown key 'bogus'"},
		{"http section", "http:\n  address: a\n  port: 1\n", "unknown key 'http'"},
		{"missing key", "{}\n", "missing required key 'certificate_profiles'"},
		{"not a sequence", "certificate_profiles: 1\n", "must be a sequence"},
		{"entry not a mapping", "certificate_profiles:\n  - 1\n", "must be a mapping"},
		{"missing name", "certificate_profiles:\n  - usage:\n      basic_usages: [digitalSignature]\n", "missing required key 'certificate_profiles[].name'"},
		{"empty name", "certificate_profiles:\n  - name: \"\"\n", "must not be empty"},
		{"unknown profile key", "certificate_profiles:\n  - name: p\n    bogus: 1\n", "unknown key 'bogus'"},
		{"usage not a mapping", "certificate_profiles:\n  - name: p\n    usage: 1\n", "must be a mapping"},
		{"unknown usage key", "certificate_profiles:\n  - name: p\n    usage:\n      name: q\n", "unknown key 'name'"},
		{"policy cps not a sequence", "certificate_profiles:\n  - name: p\n    policy:\n      cps: 1\n", "must be a sequence"},
		{"cps missing oid", "certificate_profiles:\n  - name: p\n    policy:\n      cps:\n        - uri: u\n", "missing required key 'certificate_profiles[].policy.cps[].oid'"},
		{"template aia not a mapping", "certificate_profiles:\n  - name: p\n    template:\n      aia: 1\n", "must be a mapping"},
		{"unknown aia key", "certificate_profiles:\n  - name: p\n    template:\n      aia:\n        bogus: 1\n", "unknown key 'bogus'"},
		{"subject key identifier not a boolean", "certificate_profiles:\n  - name: p\n    subject_key_identifier: yes\n", "subject_key_identifier must be a boolean"},
		{"authority key identifier not a boolean", "certificate_profiles:\n  - name: p\n    authority_key_identifier: 1\n", "authority_key_identifier must be a boolean"},
		{"duplicate profile name", "certificate_profiles:\n  - name: p\n  - name: p\n", "duplicate certificate_profiles name"},
	}
	for _, test := range cases {
		path := writeTestFiles(t, map[string]string{"profiles.yaml": test.profiles}, "profiles.yaml")
		_, err := LoadCertificateProfiles(path)
		if err == nil {
			t.Errorf("%s: accepted", test.name)
			continue
		}
		if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %q does not contain %q", test.name, err, test.want)
		}
	}
}

func TestLoadProfileKeyIdentifierSwitches(t *testing.T) {
	path := writeTestFiles(t, map[string]string{"profiles.yaml": `certificate_profiles:
  - name: "default"
  - name: "explicit-true"
    subject_key_identifier: true
    authority_key_identifier: true
  - name: "disabled"
    subject_key_identifier: false
    authority_key_identifier: false
`}, "profiles.yaml")
	profiles, err := LoadCertificateProfiles(path)
	if err != nil {
		t.Fatalf("LoadCertificateProfiles: %v", err)
	}
	if len(profiles) != 3 {
		t.Fatalf("profiles = %d", len(profiles))
	}
	want := map[string][2]bool{
		"default":       {true, true},
		"explicit-true": {true, true},
		"disabled":      {false, false},
	}
	for index := range profiles {
		profile := &profiles[index]
		expected, ok := want[profile.Name]
		if !ok {
			t.Fatalf("unexpected profile %q", profile.Name)
		}
		if profile.IncludesSubjectKeyIdentifier() != expected[0] ||
			profile.IncludesAuthorityKeyIdentifier() != expected[1] {
			t.Errorf("%s: identifiers = %v/%v, want %v/%v", profile.Name,
				profile.IncludesSubjectKeyIdentifier(), profile.IncludesAuthorityKeyIdentifier(),
				expected[0], expected[1])
		}
	}
	if profiles[0].SubjectKeyIdentifier != nil || profiles[0].AuthorityKeyIdentifier != nil {
		t.Error("unset switches are not nil")
	}
	if profiles[1].SubjectKeyIdentifier == nil || !*profiles[1].SubjectKeyIdentifier ||
		profiles[1].AuthorityKeyIdentifier == nil || !*profiles[1].AuthorityKeyIdentifier {
		t.Error("explicit true switches not stored")
	}
	if profiles[2].SubjectKeyIdentifier == nil || *profiles[2].SubjectKeyIdentifier ||
		profiles[2].AuthorityKeyIdentifier == nil || *profiles[2].AuthorityKeyIdentifier {
		t.Error("false switches not stored")
	}

	// A nil profile behaves like one with both switches unset.
	var absent *CertificateProfile
	if !absent.IncludesSubjectKeyIdentifier() || !absent.IncludesAuthorityKeyIdentifier() {
		t.Error("nil profile does not default to true")
	}
}

func TestLoadServer(t *testing.T) {
	hsmPath := writeTestFiles(t, map[string]string{"hsm.yaml": fullHSM}, "hsm.yaml")
	serverPath := writeTestFiles(t, map[string]string{"server.yaml": fullServer}, "server.yaml")

	cfg, err := LoadServer("/var/lib/anyca/store.db", hsmPath, serverPath)
	if err != nil {
		t.Fatalf("LoadServer: %v", err)
	}
	if cfg.Store.Path != "/var/lib/anyca/store.db" {
		t.Errorf("store path = %q", cfg.Store.Path)
	}
	if cfg.HTTP.Address != "127.0.0.1" || cfg.HTTP.Port != 8080 ||
		cfg.HTTP.MaxConnections != 16 || cfg.HTTP.RequestsPerSecond != 100 ||
		cfg.HTTP.RequestBurst != 200 {
		t.Errorf("http = %+v", cfg.HTTP)
	}
	if cfg.HTTP.TLSCertFile != "/etc/anyca/server.crt" ||
		cfg.HTTP.TLSKeyFile != "/etc/anyca/server.key" {
		t.Errorf("TLS files = %q %q", cfg.HTTP.TLSCertFile, cfg.HTTP.TLSKeyFile)
	}
	if len(cfg.HTTP.TrustedProxies) != 2 || cfg.HTTP.TrustedProxies[0] != "127.0.0.1/32" {
		t.Errorf("trusted proxies = %v", cfg.HTTP.TrustedProxies)
	}
	if cfg.CRLPublicPath != "./crl" || cfg.CACertsPublishPath != "./cacerts" {
		t.Errorf("publish paths = %q %q", cfg.CRLPublicPath, cfg.CACertsPublishPath)
	}
	if len(cfg.HSMProviders) != 1 || len(cfg.CertificateProfiles) != 0 {
		t.Errorf("providers = %+v, profiles = %+v", cfg.HSMProviders, cfg.CertificateProfiles)
	}
}

func TestLoadServerOptionalPublishPaths(t *testing.T) {
	hsmPath := writeTestFiles(t, map[string]string{"hsm.yaml": fullHSM}, "hsm.yaml")
	serverPath := writeTestFiles(t, map[string]string{
		"server.yaml": "http:\n  address: \"0.0.0.0\"\n  port: 8443\n",
	}, "server.yaml")
	cfg, err := LoadServer("store.db", hsmPath, serverPath)
	if err != nil {
		t.Fatalf("LoadServer: %v", err)
	}
	if cfg.CRLPublicPath != "" || cfg.CACertsPublishPath != "" {
		t.Errorf("publish paths = %q %q", cfg.CRLPublicPath, cfg.CACertsPublishPath)
	}
}

func TestLoadServerErrors(t *testing.T) {
	hsmPath := writeTestFiles(t, map[string]string{"hsm.yaml": fullHSM}, "hsm.yaml")
	cases := []struct {
		name   string
		server string
		want   string
	}{
		{"empty file", "\n", "empty"},
		{"unknown key", "bogus: 1\n", "unknown key 'bogus'"},
		{"shared store section", "http:\n  address: a\n  port: 1\nstore:\n  path: s\n", "unknown key 'store'"},
		{"missing http", "{}\n", "missing required key 'http'"},
		{"http not a mapping", "http: 1\n", "must be a mapping"},
		{"port zero", "http:\n  address: a\n  port: 0\n", "between 1 and 65535"},
		{"port large", "http:\n  address: a\n  port: 65536\n", "out of range"},
		{"negative port", "http:\n  address: a\n  port: -1\n", "non-negative integer"},
		{"tls cert without key", "http:\n  address: a\n  port: 1\n  tls_cert_file: c\n", "must be set together"},
		{"tls key without cert", "http:\n  address: a\n  port: 1\n  tls_key_file: k\n", "must be set together"},
		{"trusted proxies not a sequence", "http:\n  address: a\n  port: 1\n  trusted_proxies: \"127.0.0.1\"\n", "must be a sequence"},
		{"empty trusted proxy", "http:\n  address: a\n  port: 1\n  trusted_proxies:\n    - \"\"\n", "must not be empty"},
		{"duplicate key", "http:\n  address: a\n  address: b\n  port: 1\n", "duplicate key 'address'"},
		{"crl path not a string", "http:\n  address: a\n  port: 1\ncrl_publish_path:\n  - ./crl\n", "must be a string"},
		{"cacerts path not a string", "http:\n  address: a\n  port: 1\ncacerts_publish_path: 42\n", "must be a string"},
	}
	for _, test := range cases {
		serverPath := writeTestFiles(t, map[string]string{"server.yaml": test.server}, "server.yaml")
		_, err := LoadServer("store.db", hsmPath, serverPath)
		if err == nil {
			t.Errorf("%s: accepted", test.name)
			continue
		}
		if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %q does not contain %q", test.name, err, test.want)
		}
	}
}

func TestLoadMissingFiles(t *testing.T) {
	hsmPath := writeTestFiles(t, map[string]string{"hsm.yaml": fullHSM}, "hsm.yaml")
	profilePath := writeTestFiles(t, map[string]string{"profiles.yaml": fullProfiles}, "profiles.yaml")
	serverPath := writeTestFiles(t, map[string]string{"server.yaml": fullServer}, "server.yaml")
	missing := filepath.Join(t.TempDir(), "missing.yaml")

	_, err := Load("store.db", "", "")
	requireErrorContains(t, err, "HSM provider configuration file is required")

	_, err = Load("store.db", missing, "")
	if err == nil {
		t.Error("missing HSM file accepted")
	}

	_, err = Load("store.db", hsmPath, missing)
	if err == nil {
		t.Error("missing profile file accepted")
	}

	_, err = Load("store.db", hsmPath, profilePath)
	if err != nil {
		t.Errorf("valid files rejected: %v", err)
	}

	_, err = LoadServer("store.db", hsmPath, "")
	requireErrorContains(t, err, "server configuration file is required")

	_, err = LoadServer("store.db", missing, serverPath)
	if err == nil {
		t.Error("missing HSM file accepted by LoadServer")
	}

	_, err = LoadServer("store.db", hsmPath, missing)
	if err == nil {
		t.Error("missing server file accepted")
	}
}
