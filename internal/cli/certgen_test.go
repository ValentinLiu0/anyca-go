/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"crypto/x509"
	"testing"
	"time"
)

// TestResolveCertificateValidity covers the single validity policy used by
// every issuance path.  The exact-expiry case is the regression test for
// OCSP signer reissuance: the previous code rounded the remaining lifetime up
// to whole days, which pushed notAfter past the CA and failed the update.
func TestResolveCertificateValidity(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	issuer := &x509.Certificate{
		NotBefore: now.Add(-2 * time.Hour),
		NotAfter:  now.Add(10 * 24 * time.Hour),
	}
	start := now.Add(-time.Hour).Unix()

	// Exact expiry equal to the issuer's NotAfter must be preserved exactly.
	gotStart, gotEnd, err := resolveCertificateValidity(issuer, start, 0, issuer.NotAfter.Unix())
	if err != nil {
		t.Fatalf("exact range: %v", err)
	}
	if gotStart != start || gotEnd != issuer.NotAfter.Unix() {
		t.Errorf("exact range = %d/%d, want %d/%d", gotStart, gotEnd, start, issuer.NotAfter.Unix())
	}

	// One second past the issuer must be rejected.
	if _, _, err := resolveCertificateValidity(issuer, start, 0, issuer.NotAfter.Unix()+1); err == nil {
		t.Error("exact range beyond the issuer was accepted")
	}

	// An exact range that ends before it starts is empty.
	if _, _, err := resolveCertificateValidity(issuer, start, 0, start); err == nil {
		t.Error("empty exact range was accepted")
	}

	// Explicit days that fit inside the issuer are honored.
	_, gotEnd, err = resolveCertificateValidity(issuer, start, 9, 0)
	if err != nil {
		t.Fatalf("explicit range: %v", err)
	}
	if want := start + 9*86400; gotEnd != want {
		t.Errorf("explicit range end = %d, want %d", gotEnd, want)
	}

	// Explicit days beyond the issuer are rejected.
	if _, _, err := resolveCertificateValidity(issuer, start, 11, 0); err == nil {
		t.Error("explicit range beyond the issuer was accepted")
	}

	// The default lifetime is clamped to the issuer instead of failing.
	gotStart, gotEnd, err = resolveCertificateValidity(issuer, 0, 0, 0)
	if err != nil {
		t.Fatalf("default range: %v", err)
	}
	if gotEnd != issuer.NotAfter.Unix() {
		t.Errorf("default range end = %d, want the issuer expiry %d", gotEnd, issuer.NotAfter.Unix())
	}
	if gotStart < now.Unix() || gotStart < issuer.NotBefore.Unix() {
		t.Errorf("default range start = %d", gotStart)
	}

	// A self-signed certificate has no issuer bound.
	gotStart, gotEnd, err = resolveCertificateValidity(nil, start, 1, 0)
	if err != nil {
		t.Fatalf("self-signed range: %v", err)
	}
	if gotStart != start || gotEnd != start+86400 {
		t.Errorf("self-signed range = %d/%d", gotStart, gotEnd)
	}
}
