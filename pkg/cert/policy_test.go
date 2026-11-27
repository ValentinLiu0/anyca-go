/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func sanDER(t *testing.T, names ...asn1.RawValue) []byte {
	t.Helper()
	value, err := asn1.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestBuilderAcceptsEd25519SubjectKey(t *testing.T) {
	issuerKey := testKey(t, false)
	issuer := NewBuilder()
	if err := issuer.SetSubject("CN=Issuer,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := issuer.SetPublicKey(issuerKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := issuer.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	if err := issuer.AddKeyUsage(x509util.KUKeyCertSign | x509util.KUCRLSign); err != nil {
		t.Fatal(err)
	}
	issuerDER, err := issuer.Create(issuerKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	builder := NewBuilder()
	if err := builder.SetIssuerCertificate(issuerDER); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetSubject("CN=Ed25519 Leaf"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKeyDER(spki); err != nil {
		t.Fatalf("SetPublicKeyDER: %v", err)
	}
	if err := builder.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	der, err := builder.Create(issuerKey, x509util.SHA384)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := certificate.PublicKey.(ed25519.PublicKey); !ok {
		t.Errorf("public key type = %T", certificate.PublicKey)
	}
}

func TestBuilderRejectsInvalidBasicConstraints(t *testing.T) {
	key := testKey(t, false)
	leafWithPathLen, err := asn1.Marshal(struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional"`
	}{IsCA: false, MaxPathLen: 5})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		value []byte
	}{
		{"cA=false pathLen", leafWithPathLen},
		{"malformed", []byte{0x30, 0x01, 0x00}},
		{"negative pathLen", []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0xfb}},
	}
	for _, test := range cases {
		builder := NewBuilder()
		if err := builder.SetSubject("CN=Bad BC"); err != nil {
			t.Fatal(err)
		}
		if err := builder.SetPublicKey(key.Public()); err != nil {
			t.Fatal(err)
		}
		if err := builder.AddExtension(x509util.OIDBasicConstraints, true, test.value); err != nil {
			t.Fatal(err)
		}
		if err := builder.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
			t.Fatal(err)
		}
		if _, err := builder.Create(key, x509util.SHA384); err == nil {
			t.Errorf("%s: Create accepted invalid basicConstraints", test.name)
		}
	}

	builder := NewBuilder()
	if err := builder.SetSubject("CN=Duplicate BC"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(key.Public()); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Create(key, x509util.SHA384); err == nil {
		t.Error("Create accepted duplicate basicConstraints")
	}
}

func TestBuilderEmptySubjectRequiresCriticalSAN(t *testing.T) {
	key := testKey(t, false)
	emptyName := []byte{0x30, 0x00}
	san := sanDER(t, asn1.RawValue{Class: 2, Tag: 2, Bytes: []byte("example.test")})

	newBuilder := func() *Builder {
		builder := NewBuilder()
		if err := builder.SetSubjectDER(emptyName); err != nil {
			t.Fatal(err)
		}
		if err := builder.SetPublicKey(key.Public()); err != nil {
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

	if _, err := newBuilder().Create(key, x509util.SHA384); err == nil {
		t.Error("empty subject without SAN accepted")
	}

	builder := newBuilder()
	if err := builder.AddExtension(x509util.OIDSubjectAltName, false, san); err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Create(key, x509util.SHA384); err == nil {
		t.Error("empty subject with a non-critical SAN accepted")
	}

	builder = newBuilder()
	if err := builder.AddExtension(x509util.OIDSubjectAltName, true, san); err != nil {
		t.Fatal(err)
	}
	der, err := builder.Create(key, x509util.SHA384)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(certificate.DNSNames) != 1 || certificate.DNSNames[0] != "example.test" {
		t.Errorf("DNSNames = %v", certificate.DNSNames)
	}
	critical := false
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(x509util.OIDSubjectAltName) {
			critical = extension.Critical
		}
	}
	if !critical {
		t.Error("SAN not critical")
	}
}

func TestBuilderRejectsMalformedSubjectAltName(t *testing.T) {
	key := testKey(t, false)
	builder := NewBuilder()
	if err := builder.SetSubject("CN=Bad SAN"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(key.Public()); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddExtension(x509util.OIDSubjectAltName, false, []byte{0x30, 0x02, 0x89, 0x00}); err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Create(key, x509util.SHA384); err == nil {
		t.Error("malformed SAN accepted")
	}
}
