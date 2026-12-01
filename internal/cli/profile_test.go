/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"strings"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func extensionIDs(builder *cert.Builder) map[string]bool {
	ids := make(map[string]bool)
	for _, extension := range builder.Extensions() {
		ids[extension.Id.String()] = true
	}
	return ids
}

func boolPointer(value bool) *bool { return &value }

// TestKeyIdentifierExtensions verifies the profile switches and the issuer
// and command-line rules that also decide the key identifier extensions.
func TestKeyIdentifierExtensions(t *testing.T) {
	request := &cert.Request{}
	cases := []struct {
		name       string
		profile    *config.CertificateProfile
		options    certificateOptions
		selfSigned bool
		wantSKI    bool
		wantAKI    bool
	}{
		{
			name:    "HSM subject defaults",
			options: certificateOptions{},
			wantSKI: true,
			wantAKI: true,
		},
		{
			name:       "self-signed has no authority key identifier",
			options:    certificateOptions{},
			selfSigned: true,
			wantSKI:    true,
		},
		{
			name: "profile disables both",
			profile: &config.CertificateProfile{
				SubjectKeyIdentifier:   boolPointer(false),
				AuthorityKeyIdentifier: boolPointer(false),
			},
			options: certificateOptions{},
		},
		{
			name: "profile disables only the subject key identifier",
			profile: &config.CertificateProfile{
				SubjectKeyIdentifier: boolPointer(false),
			},
			options: certificateOptions{},
			wantAKI: true,
		},
		{
			name: "profile keeps both enabled",
			profile: &config.CertificateProfile{
				SubjectKeyIdentifier:   boolPointer(true),
				AuthorityKeyIdentifier: boolPointer(true),
			},
			options: certificateOptions{},
			wantSKI: true,
			wantAKI: true,
		},
		{
			name:       "self-signed ignores an enabled authority key identifier",
			profile:    &config.CertificateProfile{AuthorityKeyIdentifier: boolPointer(true)},
			options:    certificateOptions{},
			selfSigned: true,
			wantSKI:    true,
		},
		{
			name:    "CSR with the default switches",
			options: certificateOptions{request: request, addSKI: true, addAKI: true},
			wantSKI: true,
			wantAKI: true,
		},
		{
			name:    "CSR flags suppress the extensions",
			options: certificateOptions{request: request, isCA: true},
		},
		{
			name: "profile disables both on a CSR certificate",
			profile: &config.CertificateProfile{
				SubjectKeyIdentifier:   boolPointer(false),
				AuthorityKeyIdentifier: boolPointer(false),
			},
			options: certificateOptions{request: request, addSKI: true, addAKI: true},
		},
		{
			name:    "CSR --no-ski leaves the authority key identifier",
			profile: &config.CertificateProfile{},
			options: certificateOptions{request: request, addAKI: true},
			wantAKI: true,
		},
	}
	for _, test := range cases {
		ski, aki := keyIdentifierExtensions(test.profile, &test.options, test.selfSigned)
		if ski != test.wantSKI || aki != test.wantAKI {
			t.Errorf("%s: extensions = %v/%v, want %v/%v", test.name,
				ski, aki, test.wantSKI, test.wantAKI)
		}
	}
}

// TestWarnKeyIdentifierPolicy verifies the warnings for key identifier
// extensions that are discouraged for the certificate type.
func TestWarnKeyIdentifierPolicy(t *testing.T) {
	const (
		wantAKI = "authorityKeyIdentifier to a CA certificate"
		wantSKI = "subjectKeyIdentifier to an end-entity certificate"
	)
	profile := &config.CertificateProfile{Name: "test"}
	cases := []struct {
		name    string
		profile *config.CertificateProfile
		isCA    bool
		addSKI  bool
		addAKI  bool
		want    string
	}{
		{"CA with authority key identifier", profile, true, false, true, wantAKI},
		{"CA with subject key identifier", profile, true, true, false, ""},
		{"CA with both", profile, true, true, true, wantAKI},
		{"CA without key identifiers", profile, true, false, false, ""},
		{"end-entity with subject key identifier", profile, false, true, true, wantSKI},
		{"end-entity with authority key identifier", profile, false, false, true, ""},
		{"end-entity with both", profile, false, true, true, wantSKI},
		{"end-entity without key identifiers", profile, false, false, false, ""},
		{"no profile adds nothing", nil, false, true, true, ""},
	}
	for _, test := range cases {
		app, stderr := testExtensionApp()
		app.warnKeyIdentifierPolicy(test.profile, test.isCA, test.addSKI, test.addAKI)
		switch {
		case test.want == "" && stderr.Len() != 0:
			t.Errorf("%s: unexpected warning %q", test.name, stderr.String())
		case test.want != "" && !strings.Contains(stderr.String(), test.want):
			t.Errorf("%s: warning %q does not contain %q", test.name, stderr.String(), test.want)
		}
	}
}

// TestAddProfileExtensions verifies that each optional profile part adds only
// its own extensions and that absent or empty parts add nothing.
func TestAddProfileExtensions(t *testing.T) {
	app, stderr := testExtensionApp()
	profile := &config.CertificateProfile{
		Name: "all",
		Usage: &config.CertificateUsage{
			EnhancedUsageOIDs: []string{"1.3.6.1.5.5.7.3.3"},
		},
		Policy: &config.CertificatePolicy{CPS: []config.PolicyCPS{{OID: "2.23.140.1.4.1"}}},
		Template: &config.CertificateTemplate{
			AIA: config.TemplateAIA{
				IssuerURIs: []string{"http://example.test/ca.crt"},
				OCSPURIs:   []string{"http://example.test/ocsp/ca"},
			},
			CRLURIs: []string{"http://example.test/crl/ca.crl"},
		},
	}
	builder := cert.NewBuilder()
	if !app.addProfileExtensions(builder, profile) {
		t.Fatalf("addProfileExtensions: %s", stderr.String())
	}
	ids := extensionIDs(builder)
	for _, oid := range []string{
		x509util.OIDExtendedKeyUsage.String(),
		x509util.OIDCertificatePolicies.String(),
		x509util.OIDAuthorityInfoAccess.String(),
		x509util.OIDCRLDistributionPoints.String(),
	} {
		if !ids[oid] {
			t.Errorf("extension %s missing", oid)
		}
	}

	empty := cert.NewBuilder()
	if !app.addProfileExtensions(empty, &config.CertificateProfile{Name: "empty"}) {
		t.Fatal("empty profile rejected")
	}
	if len(empty.Extensions()) != 0 {
		t.Errorf("empty profile added %d extensions", len(empty.Extensions()))
	}

	emptyParts := cert.NewBuilder()
	if !app.addProfileExtensions(emptyParts, &config.CertificateProfile{
		Name:     "empty-parts",
		Usage:    &config.CertificateUsage{},
		Policy:   &config.CertificatePolicy{},
		Template: &config.CertificateTemplate{},
	}) {
		t.Fatal("empty parts rejected")
	}
	if len(emptyParts.Extensions()) != 0 {
		t.Errorf("empty parts added %d extensions", len(emptyParts.Extensions()))
	}

	// Every present part adds its extension regardless of whether the
	// certificate is self-signed.
	selfSigned := cert.NewBuilder()
	if !app.addProfileExtensions(selfSigned, profile) {
		t.Fatal("self-signed profile rejected")
	}
	selfSignedIDs := extensionIDs(selfSigned)
	if !selfSignedIDs[x509util.OIDExtendedKeyUsage.String()] ||
		!selfSignedIDs[x509util.OIDCertificatePolicies.String()] ||
		!selfSignedIDs[x509util.OIDAuthorityInfoAccess.String()] ||
		!selfSignedIDs[x509util.OIDCRLDistributionPoints.String()] {
		t.Errorf("extensions missing: %v", selfSignedIDs)
	}
}
