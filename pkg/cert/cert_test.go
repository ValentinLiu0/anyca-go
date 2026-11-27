/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func testKey(t *testing.T, rsaKey bool) crypto.Signer {
	t.Helper()
	if rsaKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestBuilderSelfSigned(t *testing.T) {
	key := testKey(t, true)
	builder := NewBuilder()
	if err := builder.SetSubject("CN=Root,O=AnyCA,C=CN"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(key.Public()); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetValidity(1700000000, 30); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetSerial([]byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddSubjectKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(true, Uint32(0)); err != nil {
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
	if certificate.SerialNumber.Cmp(new(big.Int).SetBytes([]byte{1, 2, 3})) != 0 {
		t.Errorf("serial = %v", certificate.SerialNumber)
	}
	if !certificate.IsCA || certificate.MaxPathLen != 0 || !certificate.MaxPathLenZero {
		t.Errorf("basicConstraints: IsCA=%v MaxPathLen=%d", certificate.IsCA, certificate.MaxPathLen)
	}
	if certificate.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("keyUsage = %v", certificate.KeyUsage)
	}
	if len(certificate.SubjectKeyId) != 20 {
		t.Errorf("subjectKeyId length = %d", len(certificate.SubjectKeyId))
	}
	if certificate.SignatureAlgorithm != x509.SHA384WithRSA {
		t.Errorf("signature algorithm = %v", certificate.SignatureAlgorithm)
	}
	if err := certificate.CheckSignatureFrom(certificate); err != nil {
		t.Errorf("self signature: %v", err)
	}
}

func TestBuilderCAKeyUsageConsistency(t *testing.T) {
	key := testKey(t, false)
	cases := []struct {
		name    string
		isCA    bool
		usage   x509util.KeyUsage
		wantErr bool
	}{
		{"CA without keyCertSign", true, x509util.KUDigitalSignature | x509util.KUCRLSign, true},
		{"CA with keyCertSign", true, x509util.KUKeyCertSign | x509util.KUCRLSign, false},
		{"leaf with keyCertSign", false, x509util.KUDigitalSignature | x509util.KUKeyCertSign, true},
		{"leaf without keyCertSign", false, x509util.KUDigitalSignature, false},
	}
	for _, test := range cases {
		builder := NewBuilder()
		if err := builder.SetSubject("CN=Profile,O=AnyCA"); err != nil {
			t.Fatal(err)
		}
		if err := builder.SetPublicKey(key.Public()); err != nil {
			t.Fatal(err)
		}
		if err := builder.SetValidity(1700000000, 30); err != nil {
			t.Fatal(err)
		}
		if err := builder.AddBasicConstraints(test.isCA, nil); err != nil {
			t.Fatal(err)
		}
		if err := builder.AddKeyUsage(test.usage); err != nil {
			t.Fatal(err)
		}
		_, err := builder.Create(key, x509util.SHA384)
		if (err != nil) != test.wantErr {
			t.Errorf("%s: Create error = %v, wantErr %v", test.name, err, test.wantErr)
		}
	}
}

func TestBuilderIssued(t *testing.T) {
	caKey := testKey(t, false)
	ca := NewBuilder()
	if err := ca.SetSubject("CN=Root,O=AnyCA,C=CN"); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetPublicKey(caKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := ca.AddSubjectKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := ca.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	if err := ca.AddKeyUsage(x509util.KUDigitalSignature | x509util.KUKeyCertSign | x509util.KUCRLSign); err != nil {
		t.Fatal(err)
	}
	caDER, err := ca.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	leafKey := testKey(t, true)
	leaf := NewBuilder()
	if err := leaf.SetIssuerCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetSubject("CN=Leaf,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetPublicKey(leafKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddSubjectKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddAuthorityKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	eku := []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 3}}
	if err := leaf.AddExtendedKeyUsage(eku); err != nil {
		t.Fatal(err)
	}
	policies := []x509util.Policy{{OID: asn1.ObjectIdentifier{2, 23, 140, 1, 4, 1}, CPSURI: "https://example.test/cps"}}
	if err := leaf.AddCertificatePolicies(policies); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddAuthorityInfoAccess([]string{"http://example.test/ca.crt"}, []string{"http://example.test/ocsp"}); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddCRLDistributionPoints([]string{"http://example.test/ca.crl"}); err != nil {
		t.Fatal(err)
	}
	leafDER, err := leaf.Create(caKey, x509util.SHA512)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := leafCert.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("leaf signature: %v", err)
	}
	if leafCert.KeyUsage != x509.KeyUsageDigitalSignature || leafCert.IsCA {
		t.Errorf("leaf key usage/CA: %v %v", leafCert.KeyUsage, leafCert.IsCA)
	}
	if len(leafCert.ExtKeyUsage) != 1 || leafCert.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning {
		t.Errorf("extended key usage: %v", leafCert.ExtKeyUsage)
	}
	if len(leafCert.SubjectKeyId) != 20 || len(leafCert.AuthorityKeyId) != 20 {
		t.Errorf("key identifiers: %d/%d", len(leafCert.SubjectKeyId), len(leafCert.AuthorityKeyId))
	}
	if len(leafCert.OCSPServer) != 1 || len(leafCert.IssuingCertificateURL) != 1 ||
		len(leafCert.CRLDistributionPoints) != 1 {
		t.Errorf("AIA/CDP: %v %v %v", leafCert.OCSPServer,
			leafCert.IssuingCertificateURL, leafCert.CRLDistributionPoints)
	}
}

func TestBuilderRejectsValidityOutsideIssuer(t *testing.T) {
	caKey := testKey(t, false)
	now := time.Now().Unix()
	ca := NewBuilder()
	if err := ca.SetSubject("CN=Root,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetPublicKey(caKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetValidity(now-60, 30); err != nil {
		t.Fatal(err)
	}
	if err := ca.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	caDER, err := ca.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	leafKey := testKey(t, true)
	leaf := NewBuilder()
	if err := leaf.SetIssuerCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetSubject("CN=Leaf,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetPublicKey(leafKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetValidity(now-60, 31); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Create(caKey, x509util.SHA384); err == nil {
		t.Fatal("certificate validity outside the issuer validity was accepted")
	}
}

// A CA that may sign CRLs but not certificates (keyUsage without
// keyCertSign) must not issue a certificate.  The CA can be loaded for CRL
// publication, so the check belongs in the issuance path.
func TestBuilderRejectsIssuerWithoutKeyCertSign(t *testing.T) {
	caKey := testKey(t, false)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CRL Only CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, template, template,
		caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	leafKey := testKey(t, false)
	leaf := NewBuilder()
	if err := leaf.SetIssuerCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetSubject("CN=Leaf,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetPublicKey(leafKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	_, err = leaf.Create(caKey, x509util.SHA384)
	if err == nil {
		t.Fatal("issuer without keyCertSign accepted")
	}
	if !strings.Contains(err.Error(), "keyCertSign") {
		t.Errorf("error = %v", err)
	}
}

func TestBuilderDefaultValidityFitsIssuer(t *testing.T) {
	caKey := testKey(t, false)
	now := time.Now().Unix()
	ca := NewBuilder()
	if err := ca.SetSubject("CN=Root,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetPublicKey(caKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetValidity(now-60, 30); err != nil {
		t.Fatal(err)
	}
	if err := ca.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	caDER, err := ca.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey := testKey(t, true)
	leaf := NewBuilder()
	if err := leaf.SetIssuerCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetSubject("CN=Leaf,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.SetPublicKey(leafKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := leaf.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	leafDER, err := leaf.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatalf("default validity: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if leafCert.NotAfter.After(caCert.NotAfter) || leafCert.NotBefore.Before(caCert.NotBefore) {
		t.Errorf("default validity %v..%v outside issuer %v..%v",
			leafCert.NotBefore, leafCert.NotAfter, caCert.NotBefore, caCert.NotAfter)
	}
}

func TestBuilderRejectsSubordinateCAUnderPathLenZero(t *testing.T) {
	caKey := testKey(t, false)
	now := time.Now().Unix()
	ca := NewBuilder()
	if err := ca.SetSubject("CN=Root,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetPublicKey(caKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := ca.SetValidity(now-60, 30); err != nil {
		t.Fatal(err)
	}
	if err := ca.AddBasicConstraints(true, Uint32(0)); err != nil {
		t.Fatal(err)
	}
	caDER, err := ca.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name  string
		basic func(*Builder) error
	}{
		{"basic", func(builder *Builder) error { return builder.AddBasicConstraints(true, nil) }},
		{"raw extension", func(builder *Builder) error {
			extension, err := x509util.BasicConstraints(true, nil)
			if err != nil {
				return err
			}
			return builder.AddExtension(x509util.OIDBasicConstraints, extension.Critical, extension.Value)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			subKey := testKey(t, false)
			sub := NewBuilder()
			if err := sub.SetIssuerCertificate(caDER); err != nil {
				t.Fatal(err)
			}
			if err := sub.SetSubject("CN=Sub,O=AnyCA"); err != nil {
				t.Fatal(err)
			}
			if err := sub.SetPublicKey(subKey.Public()); err != nil {
				t.Fatal(err)
			}
			if err := test.basic(sub); err != nil {
				t.Fatal(err)
			}
			if _, err := sub.Create(caKey, x509util.SHA384); err == nil {
				t.Fatal("subordinate CA below pathLenConstraint 0 was accepted")
			}
		})
	}
}

func TestRequest(t *testing.T) {
	key := testKey(t, true)
	subject, err := x509util.ParseSubject("CN=Leaf,O=AnyCA")
	if err != nil {
		t.Fatal(err)
	}
	bc, err := x509util.BasicConstraints(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ku, err := x509util.KeyUsageExtension(x509util.KUDigitalSignature | x509util.KUKeyCertSign)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.CertificateRequest{
		RawSubject:      subject,
		ExtraExtensions: []pkix.Extension{bc, ku},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(request.Extensions) != 2 {
		t.Fatalf("extensions = %d", len(request.Extensions))
	}
	present, isCA, err := request.IsCA()
	if err != nil || !present || !isCA {
		t.Fatalf("IsCA = %v %v %v", present, isCA, err)
	}
	if request.PublicKey == nil {
		t.Fatal("no public key")
	}
	if !request.PublicKey.(*rsa.PublicKey).Equal(key.Public()) {
		t.Error("public key mismatch")
	}
	// Corrupting the signature must fail.
	corrupt := append([]byte(nil), der...)
	corrupt[len(corrupt)-1] ^= 0xff
	if _, err := ParseRequest(corrupt); err == nil {
		t.Error("corrupt request accepted")
	}
}

func TestRequestDuplicateBasicConstraints(t *testing.T) {
	// The CSR layer only sees the request extensions; IsCA reports the
	// duplicate.
	request := &Request{Extensions: []pkix.Extension{
		{Id: x509util.OIDBasicConstraints, Value: []byte{0x30, 0x00}},
		{Id: x509util.OIDBasicConstraints, Value: []byte{0x30, 0x00}},
	}}
	if _, _, err := request.IsCA(); err == nil {
		t.Error("duplicate basicConstraints accepted")
	}
}

func TestLoadRequestSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.csr")
	if err := os.WriteFile(path, make([]byte, maxRequestFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRequest(path); err == nil {
		t.Fatal("oversized certificate request accepted")
	}
}
