/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// TestParseSerialText checks that a serial is validated as command input, so
// a value the certificate builder would refuse is reported as an invalid
// option rather than as a later failure.
func TestParseSerialText(t *testing.T) {
	valid := map[string][]byte{
		"01":                     {0x01},
		"1":                      {0x01},
		"0x0102":                 {0x01, 0x02},
		"0001":                   {0x01},
		"7f":                     {0x7f},
		strings.Repeat("01", 20): bytes.Repeat([]byte{0x01}, 20),
	}
	for text, want := range valid {
		serial, ok := parseSerialText(text)
		if !ok {
			t.Errorf("parseSerialText(%q) rejected a valid serial", text)
			continue
		}
		if !bytes.Equal(serial, want) {
			t.Errorf("parseSerialText(%q) = %x, want %x", text, serial, want)
		}
	}

	invalid := []string{
		"",
		"zz",
		"00",
		"0000",
		strings.Repeat("01", 21),
		"80" + strings.Repeat("00", 19), // 20 bytes with the high bit set
	}
	for _, text := range invalid {
		if serial, ok := parseSerialText(text); ok {
			t.Errorf("parseSerialText(%q) = %x, accepted", text, serial)
		}
	}
}

func TestPublishCACertificateFile(t *testing.T) {
	der := []byte{0x30, 0x82, 0x01, 0x00}
	directory := filepath.Join(t.TempDir(), "nested", "cacerts")
	if err := publishCACertificateFile(directory, "root-ca", der); err != nil {
		t.Fatalf("publishCACertificateFile: %v", err)
	}
	path := filepath.Join(directory, "root-ca.crt")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, der) {
		t.Errorf("published %x, want %x", data, der)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, want 0644", info.Mode().Perm())
	}

	// An empty directory or certificate is a no-op, and a name that cannot
	// be a file name is rejected.
	if err := publishCACertificateFile("", "root-ca", der); err != nil {
		t.Errorf("empty directory: %v", err)
	}
	if err := publishCACertificateFile(directory, "root-ca", nil); err != nil {
		t.Errorf("empty certificate: %v", err)
	}
	if err := publishCACertificateFile(directory, "bad/name", der); err == nil {
		t.Error("CA name with a path separator was accepted")
	}
}

func TestWarnDeprecatedDigest(t *testing.T) {
	a, stderr := testExtensionApp()
	a.warnDeprecatedDigest(x509util.SHA256, "--digest")
	if stderr.Len() != 0 {
		t.Errorf("SHA-256 warned: %q", stderr.String())
	}
	a.warnDeprecatedDigest(x509util.SHA1, "--digest")
	if !strings.Contains(stderr.String(), "warning: --digest selects SHA-1") {
		t.Errorf("SHA-1 warning = %q", stderr.String())
	}
}

func TestValidateCAPeriods(t *testing.T) {
	a, stderr := testExtensionApp()
	if !a.validateCAPeriods(&caOptions{}) {
		t.Fatalf("empty periods rejected: %s", stderr.String())
	}
	if !a.validateCAPeriods(&caOptions{
		crlPeriodMin:  optionValue{text: "60", given: true},
		ocspPeriodMin: optionValue{text: "0", given: true},
	}) {
		t.Fatalf("valid periods rejected: %s", stderr.String())
	}

	for option, options := range map[string]*caOptions{
		"--crl-publish-period-min": {crlPeriodMin: optionValue{text: "abc", given: true}},
		"--ocsp-update-period-min": {ocspPeriodMin: optionValue{text: "-1", given: true}},
	} {
		stderr.Reset()
		if a.validateCAPeriods(options) {
			t.Errorf("%s: invalid period accepted", option)
		}
		if !strings.Contains(stderr.String(), option) {
			t.Errorf("%s: diagnostic = %q", option, stderr.String())
		}
	}
}

func TestContextInitStoreOpenError(t *testing.T) {
	directory := t.TempDir()
	hsmPath := filepath.Join(directory, "hsm.yaml")
	if err := os.WriteFile(hsmPath, []byte("hsm_providers:\n"+
		"  - name: test\n    library: /nonexistent/libtest.so\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(directory, "missing", "store.db")

	a, stderr := testExtensionApp()
	a.databasePath = missing
	a.hsmConfigPath = hsmPath
	if context, ok := a.contextInit(false); ok || context != nil {
		t.Fatalf("contextInit = %+v, %v", context, ok)
	}
	message := stderr.String()
	for _, want := range []string{"cannot open store", missing, "open the database file"} {
		if !strings.Contains(message, want) {
			t.Errorf("diagnostic %q does not contain %q", message, want)
		}
	}
	// The message must not repeat the "cannot open store" prefix; the store
	// package already includes the path and the failing step.
	if count := strings.Count(message, "cannot open store"); count != 1 {
		t.Errorf("store failure reported %d times: %q", count, message)
	}
}

func TestValidateCertificateProfile(t *testing.T) {
	a, stderr := testExtensionApp()
	cfg := &config.Config{CertificateProfiles: []config.CertificateProfile{
		{
			Name:  "ca",
			Usage: &config.CertificateUsage{BasicUsages: []string{"keyCertSign"}},
		},
		{
			Name:  "bad-usage",
			Usage: &config.CertificateUsage{BasicUsages: []string{"bogus"}},
		},
		{
			Name:  "bad-oid",
			Usage: &config.CertificateUsage{EnhancedUsageOIDs: []string{"not-an-oid"}},
		},
	}}

	if !a.validateCertificateProfile(cfg, "ca") {
		t.Fatalf("valid profile rejected: %s", stderr.String())
	}
	if a.validateCertificateProfile(cfg, "missing") {
		t.Error("missing profile accepted")
	}

	stderr.Reset()
	if a.validateCertificateProfile(cfg, "bad-usage") {
		t.Error("unsupported basic usage accepted")
	}
	if !strings.Contains(stderr.String(), "bogus") {
		t.Errorf("basic usage diagnostic = %q", stderr.String())
	}

	stderr.Reset()
	if a.validateCertificateProfile(cfg, "bad-oid") {
		t.Error("invalid extended key usage OID accepted")
	}
	if !strings.Contains(stderr.String(), "not-an-oid") {
		t.Errorf("OID diagnostic = %q", stderr.String())
	}
}
