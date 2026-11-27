/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math"
	"math/big"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// testIssuer builds a self-signed CA certificate with an exact validity range.
func testIssuer(t *testing.T, key *ecdsa.PrivateKey, notBefore, notAfter time.Time) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Issuer"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testLeafKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testChildBuilder(t *testing.T, issuerDER []byte, leafKey *ecdsa.PrivateKey,
	notBefore int64, validityDays uint32, notAfter int64) *Builder {
	t.Helper()
	builder := NewBuilder()
	if err := builder.SetIssuerCertificate(issuerDER); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetSubject("CN=Leaf,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(leafKey.Public()); err != nil {
		t.Fatal(err)
	}
	var err error
	if notAfter != 0 {
		err = builder.SetValidityRange(notBefore, notAfter)
	} else {
		err = builder.SetValidity(notBefore, validityDays)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	return builder
}

// TestBuilderValidityRangePreservesIssuerExpiry is the regression test for
// reissuing a certificate whose expiry equals the issuer's.  Rounding the
// remaining lifetime up to whole days used to push notAfter past the issuer
// and make a routine OCSP signer rotation fail.
func TestBuilderValidityRangePreservesIssuerExpiry(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := testIssuer(t, issuerKey, now.Add(-2*time.Hour), now.Add(10*24*time.Hour))
	leafKey := testLeafKey(t)

	builder := testChildBuilder(t, issuer, leafKey,
		now.Add(-time.Hour).Unix(), 0, now.Add(10*24*time.Hour).Unix())
	der, err := builder.Create(issuerKey, x509util.SHA384)
	if err != nil {
		t.Fatalf("Create with an exact range at the issuer expiry: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !certificate.NotAfter.Equal(now.Add(10 * 24 * time.Hour)) {
		t.Errorf("NotAfter = %v, want the exact requested expiry", certificate.NotAfter)
	}

	// One second past the issuer must still be rejected.
	beyond := testChildBuilder(t, issuer, leafKey,
		now.Add(-time.Hour).Unix(), 0, now.Add(10*24*time.Hour+time.Second).Unix())
	if _, err := beyond.Create(issuerKey, x509util.SHA384); err == nil {
		t.Error("validity beyond the issuer was accepted")
	}
}

func TestBuilderExplicitValidityMustFitIssuer(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := testIssuer(t, issuerKey, now.Add(-2*time.Hour), now.Add(10*24*time.Hour))
	leafKey := testLeafKey(t)

	// Eleven days do not fit in the issuer's remaining ten days.
	builder := testChildBuilder(t, issuer, leafKey, now.Add(-time.Hour).Unix(), 11, 0)
	if _, err := builder.Create(issuerKey, x509util.SHA384); err == nil {
		t.Error("explicit validity beyond the issuer was accepted")
	}

	// The default lifetime is clamped instead of being rejected.
	builder = testChildBuilder(t, issuer, leafKey, 0, 0, 0)
	der, err := builder.Create(issuerKey, x509util.SHA384)
	if err != nil {
		t.Fatalf("Create with the default lifetime: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !certificate.NotAfter.Equal(now.Add(10 * 24 * time.Hour)) {
		t.Errorf("NotAfter = %v, want the issuer expiry", certificate.NotAfter)
	}
}

// TestResolveValidityExactRangeMaxLifetime is the regression test for an
// exact notAfter that bypassed MaxValidityDays: the day-count branch enforced
// the limit but SetValidityRange did not.
func TestResolveValidityExactRangeMaxLifetime(t *testing.T) {
	start := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).Unix()
	limit := start + int64(MaxValidityDays)*secondsPerDay

	gotStart, gotEnd, err := ResolveValidity(nil, start, 0, limit)
	if err != nil {
		t.Fatalf("a lifetime of exactly MaxValidityDays was rejected: %v", err)
	}
	if gotStart != start || gotEnd != limit {
		t.Errorf("resolved range = (%d, %d), want (%d, %d)", gotStart, gotEnd, start, limit)
	}
	if _, _, err := ResolveValidity(nil, start, 0, limit+1); err == nil {
		t.Error("a lifetime one second beyond MaxValidityDays was accepted")
	}
	// A range whose limit would overflow the addition must be rejected rather
	// than wrapping into the past.
	if _, _, err := ResolveValidity(nil, math.MaxInt64-secondsPerDay, 0, math.MaxInt64); err == nil {
		t.Error("an overflowing exact range was accepted")
	}
}
