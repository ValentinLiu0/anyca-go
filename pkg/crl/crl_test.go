/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package crl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func makeCA(t *testing.T) (*ecdsa.PrivateKey, []byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	builder := cert.NewBuilder()
	if err := builder.SetSubject("CN=CRL Test CA,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(key.Public()); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddSubjectKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddKeyUsage(x509util.KUDigitalSignature | x509util.KUKeyCertSign | x509util.KUCRLSign); err != nil {
		t.Fatal(err)
	}
	der, err := builder.Create(key, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, der, certificate
}

func TestBuilder(t *testing.T) {
	key, caDER, caCert := makeCA(t)
	now := time.Now().Unix()
	builder := NewBuilder()
	if err := builder.SetIssuerCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetUpdateTimes(now-60, now+3600); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddRevokedCertificate([]byte{0x01, 0x02}, now-120, 1); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddRevokedCertificate([]byte{0x03}, now-60, 0); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddCRLNumber(42); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddAuthorityKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	der, err := builder.Create(key, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if parsed.Number.Uint64() != 42 {
		t.Errorf("crl number = %v", parsed.Number)
	}
	if len(parsed.RevokedCertificateEntries) != 2 {
		t.Fatalf("entries = %d", len(parsed.RevokedCertificateEntries))
	}
	first := parsed.RevokedCertificateEntries[0]
	if first.SerialNumber.Cmp(new(big.Int).SetBytes([]byte{1, 2})) != 0 || first.ReasonCode != 1 {
		t.Errorf("entry 0: serial %v reason %d", first.SerialNumber, first.ReasonCode)
	}
	if len(parsed.AuthorityKeyId) != 20 {
		t.Errorf("AKI length = %d", len(parsed.AuthorityKeyId))
	}
}
