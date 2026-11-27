/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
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
