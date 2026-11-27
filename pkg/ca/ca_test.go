/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func makeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type certificateOptions struct {
	serial         int64
	subject        string
	issuer         *x509.Certificate
	issuerKey      *ecdsa.PrivateKey
	key            *ecdsa.PrivateKey
	isCA           bool
	eku            []x509.ExtKeyUsage
	usage          x509.KeyUsage
	notAfter       time.Time
	subjectKeyId   []byte
	authorityKeyId []byte
}

func makeCertificate(t *testing.T, options certificateOptions) ([]byte, *x509.Certificate) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(options.serial),
		Subject:               pkix.Name{CommonName: options.subject},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              options.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  options.isCA,
		KeyUsage:              options.usage,
		ExtKeyUsage:           options.eku,
		SubjectKeyId:          options.subjectKeyId,
		AuthorityKeyId:        options.authorityKeyId,
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(time.Hour)
	}
	parent := template
	parentKey := options.key
	if options.issuer != nil {
		parent = options.issuer
		parentKey = options.issuerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &options.key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, parsed
}

type testCA struct {
	der       []byte
	cert      *x509.Certificate
	key       *ecdsa.PrivateKey
	signerDER []byte
	signer    *x509.Certificate
	signerKey *ecdsa.PrivateKey
}

func makeTestCA(t *testing.T) *testCA {
	t.Helper()
	caKey := makeKey(t)
	caDER, caCert := makeCertificate(t, certificateOptions{
		serial:  1,
		subject: "Test CA",
		key:     caKey,
		isCA:    true,
		usage:   x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	})
	signerKey := makeKey(t)
	signerDER, signerCert := makeCertificate(t, certificateOptions{
		serial:    2,
		subject:   "Test CA OCSP Signer",
		issuer:    caCert,
		issuerKey: caKey,
		key:       signerKey,
		eku:       []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		usage:     x509.KeyUsageDigitalSignature,
	})
	return &testCA{
		der:       caDER,
		cert:      caCert,
		key:       caKey,
		signerDER: signerDER,
		signer:    signerCert,
		signerKey: signerKey,
	}
}

func TestLoad(t *testing.T) {
	fixture := makeTestCA(t)
	loaded, err := Load(fixture.der, fixture.signerDER, "test-ca")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Name != "test-ca" || loaded.Certificate() == nil ||
		loaded.SignerCertificate() == nil {
		t.Fatalf("loaded = %+v", loaded)
	}
	if loaded.CertificateDER() == nil || len(loaded.SignerCertificateDER()) == 0 {
		t.Fatal("DER accessors are empty")
	}
	if !loaded.OCSPSignerAuthorized() {
		t.Error("signer unexpectedly unauthorized")
	}

	withSigner, err := Load(fixture.der, nil, "test-ca")
	if err != nil {
		t.Fatalf("Load without signer: %v", err)
	}
	if withSigner.OCSPSignerAuthorized() {
		t.Error("empty signer authorized")
	}

	nameHash := sha1.Sum(loaded.IssuerName())
	keyHash := sha1.Sum(loaded.IssuerKey())
	if !loaded.IssuerMatches(crypto.SHA1, nameHash[:], keyHash[:]) {
		t.Error("SHA-1 issuer hashes did not match")
	}
	nameHash256 := sha256.Sum256(loaded.IssuerName())
	keyHash256 := sha256.Sum256(loaded.IssuerKey())
	if !loaded.IssuerMatches(crypto.SHA256, nameHash256[:], keyHash256[:]) {
		t.Error("SHA-256 issuer hashes did not match")
	}
	if loaded.IssuerMatches(crypto.SHA1, nameHash[:], keyHash256[:]) {
		t.Error("wrong key hash matched")
	}
	if loaded.IssuerMatches(0, nameHash[:], keyHash[:]) {
		t.Error("unsupported hash matched")
	}
	if loaded.IssuerMatches(crypto.SHA1, nameHash[:], nil) {
		t.Error("empty key hash matched")
	}

	leafKey := makeKey(t)
	_, leaf := makeCertificate(t, certificateOptions{
		serial:    3,
		subject:   "Leaf",
		issuer:    fixture.cert,
		issuerKey: fixture.key,
		key:       leafKey,
		usage:     x509.KeyUsageDigitalSignature,
	})
	if !loaded.IsIssuerOf(leaf) {
		t.Error("leaf not recognized as issued by the CA")
	}
	otherFixture := makeTestCA(t)
	if loaded.IsIssuerOf(otherFixture.cert) {
		t.Error("unrelated CA recognized as issued")
	}
	if serial := CertificateSerial(leaf); new(big.Int).SetBytes(serial).Int64() != 3 {
		t.Errorf("serial = %x", serial)
	}
	if notAfter := CertificateNotAfter(leaf); notAfter != leaf.NotAfter.Unix() {
		t.Errorf("notAfter = %d", notAfter)
	}
}

func TestLoadRejectsInvalidCA(t *testing.T) {
	fixture := makeTestCA(t)
	if _, err := Load(nil, nil, "test"); err == nil {
		t.Error("empty CA certificate accepted")
	}
	if _, err := Load([]byte{1, 2, 3}, nil, "test"); err == nil {
		t.Error("malformed CA certificate accepted")
	}
	if _, err := Load(fixture.der, []byte{1, 2, 3}, "test"); err == nil {
		t.Error("malformed signer certificate accepted")
	}

	key := makeKey(t)
	notCA, _ := makeCertificate(t, certificateOptions{
		serial: 4, subject: "Not CA", key: key, usage: x509.KeyUsageDigitalSignature,
	})
	if _, err := Load(notCA, nil, "test"); err == nil {
		t.Error("non-CA certificate accepted")
	}

	noCRLSign, _ := makeCertificate(t, certificateOptions{
		serial: 5, subject: "No CRLSign", key: key, isCA: true,
		usage: x509.KeyUsageCertSign,
	})
	if _, err := Load(noCRLSign, nil, "test"); err == nil {
		t.Error("CA certificate without cRLSign accepted")
	}

	expired, _ := makeCertificate(t, certificateOptions{
		serial: 6, subject: "Expired", key: key, isCA: true,
		usage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		notAfter: time.Now().Add(-time.Minute),
	})
	if _, err := Load(expired, nil, "test"); err == nil {
		t.Error("expired CA certificate accepted")
	}

	// An unauthorized signer does not prevent the CA from loading: CRL
	// publication still works, and the responder rejects the signer per
	// request.  OCSPSignerAuthorized reports the condition.
	noEKUKey := makeKey(t)
	noEKU, _ := makeCertificate(t, certificateOptions{
		serial: 7, subject: "No EKU", issuer: fixture.cert,
		issuerKey: fixture.key, key: noEKUKey, usage: x509.KeyUsageDigitalSignature,
	})
	loaded, err := Load(fixture.der, noEKU, "test")
	if err != nil {
		t.Fatalf("Load rejected a CA because of the OCSP signer: %v", err)
	}
	if loaded.OCSPSignerAuthorized() {
		t.Error("signer certificate without OCSPSigning authorized")
	}

	// The signer certificate must be issued by the CA.
	foreignKey := makeKey(t)
	_, foreign := makeCertificate(t, certificateOptions{
		serial: 8, subject: "Foreign", key: foreignKey, isCA: true,
		usage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	})
	signerKey := makeKey(t)
	notIssued, _ := makeCertificate(t, certificateOptions{
		serial: 9, subject: "Not Issued", issuer: foreign,
		issuerKey: foreignKey, key: signerKey,
		eku:   []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		usage: x509.KeyUsageDigitalSignature,
	})
	loaded, err = Load(fixture.der, notIssued, "test")
	if err != nil {
		t.Fatalf("Load rejected a CA because of the OCSP signer: %v", err)
	}
	if loaded.OCSPSignerAuthorized() {
		t.Error("signer not issued by the CA authorized")
	}
}

func TestParseIdentity(t *testing.T) {
	key := makeKey(t)
	expiredDER, expired := makeCertificate(t, certificateOptions{
		serial: 10, subject: "Expired CA", key: key, isCA: true,
		usage:    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		notAfter: time.Now().Add(-time.Minute),
	})
	if _, err := Load(expiredDER, nil, "expired"); err == nil {
		t.Fatal("Load accepted an expired CA certificate")
	}
	identity, err := ParseIdentity(expiredDER, "expired")
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	want := sha256.Sum256(expired.RawSubjectPublicKeyInfo)
	if identity.SPKIHash() != want {
		t.Errorf("SPKI hash = %x, want %x", identity.SPKIHash(), want)
	}
	if identity.Name != "expired" || identity.Certificate() == nil {
		t.Errorf("identity = %+v", identity)
	}

	noCRLSignDER, _ := makeCertificate(t, certificateOptions{
		serial: 11, subject: "No CRLSign", key: key, isCA: true,
		usage: x509.KeyUsageCertSign,
	})
	if _, err := Load(noCRLSignDER, nil, "restricted"); err == nil {
		t.Fatal("Load accepted a CA certificate without cRLSign")
	}
	if _, err := ParseIdentity(noCRLSignDER, "restricted"); err != nil {
		t.Errorf("ParseIdentity rejected an identity-only CA certificate: %v", err)
	}

	if _, err := ParseIdentity(nil, "empty"); err == nil {
		t.Error("ParseIdentity accepted an empty certificate")
	}
	if _, err := ParseIdentity([]byte{1, 2, 3}, "malformed"); err == nil {
		t.Error("ParseIdentity accepted a malformed certificate")
	}
}

func TestIssuerNameMatches(t *testing.T) {
	fixture := makeTestCA(t)
	loaded, err := Load(fixture.der, fixture.signerDER, "test-ca")
	if err != nil {
		t.Fatal(err)
	}
	nameHash := sha1.Sum(loaded.IssuerName())
	nameHash256 := sha256.Sum256(loaded.IssuerName())
	if !loaded.IssuerNameMatches(crypto.SHA1, nameHash[:]) {
		t.Error("SHA-1 issuer name hash did not match")
	}
	if !loaded.IssuerNameMatches(crypto.SHA256, nameHash256[:]) {
		t.Error("SHA-256 issuer name hash did not match")
	}
	sha384Hash := sha512.Sum384(loaded.IssuerName())
	if !loaded.IssuerNameMatches(crypto.SHA384, sha384Hash[:]) {
		t.Error("SHA-384 issuer name hash did not match")
	}
	if loaded.IssuerNameMatches(crypto.SHA1, nameHash256[:]) {
		t.Error("wrong issuer name hash matched")
	}
	if loaded.IssuerNameMatches(0, nameHash[:]) {
		t.Error("unsupported hash matched")
	}
	if loaded.IssuerNameMatches(crypto.SHA1, nil) {
		t.Error("empty issuer name hash matched")
	}
}

func TestSameCertificateSignerRequiresDigitalSignature(t *testing.T) {
	fixture := makeTestCA(t)
	loaded, err := Load(fixture.der, fixture.der, "test-ca")
	if err != nil {
		t.Fatalf("self-signed OCSP signer rejected: %v", err)
	}
	if !loaded.OCSPSignerAuthorized() {
		t.Error("CA certificate without digitalSignature was authorized")
	}

	key := makeKey(t)
	der, _ := makeCertificate(t, certificateOptions{
		serial:  20,
		subject: "No Digital Signature CA",
		key:     key,
		isCA:    true,
		usage:   x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	})
	loaded, err = Load(der, der, "test-ca")
	if err != nil {
		t.Fatalf("Load rejected a CA certificate as its own OCSP signer: %v", err)
	}
	if loaded.OCSPSignerAuthorized() {
		t.Error("CA certificate without digitalSignature was authorized")
	}
}

func TestNameAndEndpointValidation(t *testing.T) {
	validNames := []string{"root-ca", "a b", "\xe4\xb8\xad\xe6\x96\x87"}
	for _, name := range validNames {
		if !NameIsValid(name) {
			t.Errorf("NameIsValid(%q) = false", name)
		}
	}
	invalidNames := []string{
		"", ".", "..", "a/b", "a\\b", "a:b", "a\tb", "a\x7f",
		"a<b", "a>b", "a\"b", "a|b", "a?b", "a*b",
	}
	for _, name := range invalidNames {
		if NameIsValid(name) {
			t.Errorf("NameIsValid(%q) = true", name)
		}
	}

	validEndpoints := []string{"root-ca", "a b", strings.Repeat("a", MaxEndpointLength-1)}
	for _, endpoint := range validEndpoints {
		if !EndpointIsValid(endpoint) {
			t.Errorf("EndpointIsValid(%q) = false", endpoint)
		}
	}
	invalidEndpoints := []string{
		"", "a/b", "a?b", "a#b", "a\tb",
		strings.Repeat("a", MaxEndpointLength),
	}
	for _, endpoint := range invalidEndpoints {
		if EndpointIsValid(endpoint) {
			t.Errorf("EndpointIsValid(%q) = true", endpoint)
		}
	}
}

func TestWindowsReservedNames(t *testing.T) {
	reserved := []string{
		"CON", "con", "PRN", "AUX", "NUL", "nul.crt", "COM1", "lpt9",
		"CONIN$", "CONOUT$", "trailing.", "trailing ", ".", " ",
	}
	for _, name := range reserved {
		if !windowsReservedName(name) {
			t.Errorf("windowsReservedName(%q) = false", name)
		}
	}
	allowed := []string{"root-ca", "NUL2", "COM0", "COM10", "console", "a b"}
	for _, name := range allowed {
		if windowsReservedName(name) {
			t.Errorf("windowsReservedName(%q) = true", name)
		}
	}
}

// A cross-signed CA certificate carries its own subject name as the issuer
// but is signed by a predecessor key, so the self-signature cannot be
// verified.  The differing key identifiers identify it as cross-signed, and
// it must load; a genuinely corrupt self-signed certificate must not.
func TestLoadAcceptsCrossSignedCA(t *testing.T) {
	predecessorKey := makeKey(t)
	_, predecessor := makeCertificate(t, certificateOptions{
		serial: 20, subject: "Cross Signed CA", key: predecessorKey, isCA: true,
		usage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	})
	key := makeKey(t)
	crossDER, cross := makeCertificate(t, certificateOptions{
		serial: 21, subject: "Cross Signed CA", issuer: predecessor,
		issuerKey: predecessorKey, key: key, isCA: true,
		usage:          x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		authorityKeyId: predecessor.SubjectKeyId,
	})
	if !bytes.Equal(cross.RawSubject, cross.RawIssuer) {
		t.Fatal("test certificate is not self-issued")
	}
	if len(cross.AuthorityKeyId) == 0 || len(cross.SubjectKeyId) == 0 ||
		bytes.Equal(cross.AuthorityKeyId, cross.SubjectKeyId) {
		t.Fatalf("test certificate lacks distinct key identifiers: %x/%x",
			cross.AuthorityKeyId, cross.SubjectKeyId)
	}

	signerKey := makeKey(t)
	signerDER, _ := makeCertificate(t, certificateOptions{
		serial: 22, subject: "Cross Signed CA OCSP Signer", issuer: cross,
		issuerKey: key, key: signerKey,
		eku:   []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		usage: x509.KeyUsageDigitalSignature,
	})
	loaded, err := Load(crossDER, signerDER, "cross-signed")
	if err != nil {
		t.Fatalf("Load rejected a cross-signed CA: %v", err)
	}
	if !loaded.OCSPSignerAuthorized() {
		t.Error("signer under the cross-signed CA is not authorized")
	}

	// The same subject and issuer names, signed by a different key, but
	// with key identifiers that claim the certificate's own key: this is a
	// corrupt self-signed certificate, not a cross-signature.
	corruptTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(23),
		Subject:               pkix.Name{CommonName: "Cross Signed CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3},
		AuthorityKeyId:        []byte{1, 2, 3},
	}
	corruptDER, err := x509.CreateCertificate(rand.Reader, corruptTemplate,
		predecessor, &key.PublicKey, predecessorKey)
	if err != nil {
		t.Fatal(err)
	}
	corrupt, err := x509.ParseCertificate(corruptDER)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(corrupt.RawSubject, corrupt.RawIssuer) {
		t.Fatal("test certificate is not self-issued")
	}
	if _, err := Load(corruptDER, nil, "corrupt"); err == nil {
		t.Error("a self-issued certificate with a bad signature was accepted")
	}
}
