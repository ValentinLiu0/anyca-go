/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package hsm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func curveParams(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestParseKeyTypeAndParameter(t *testing.T) {
	cases := []struct {
		text   string
		key    KeyType
		params ParameterSet
		ok     bool
	}{
		{"rsa", KeyRSA, 0, true},
		{"ec", KeyEC, 0, true},
		{"ml-dsa-44", KeyMLDSA, MLDSA44, true},
		{"ml-dsa-65", KeyMLDSA, MLDSA65, true},
		{"ml-dsa-87", KeyMLDSA, MLDSA87, true},
		{"ML-DSA-44", 0, 0, false},
		{"ed25519", 0, 0, false},
		{"", 0, 0, false},
	}
	for _, test := range cases {
		key, params, ok := ParseKeyTypeAndParameter(test.text)
		if key != test.key || params != test.params || ok != test.ok {
			t.Errorf("ParseKeyTypeAndParameter(%q) = %v, %v, %v", test.text, key, params, ok)
		}
		parsed, typeOK := ParseKeyType(test.text)
		if typeOK != test.ok || (typeOK && parsed != test.key) {
			t.Errorf("ParseKeyType(%q) = %v, %v", test.text, parsed, typeOK)
		}
	}
}

func TestCurveAndParameterNames(t *testing.T) {
	curves := []struct {
		curve   Curve
		name    string
		label   string
		openssl string
		bits    int
	}{
		{CurveP256, "p256", "ECC-P256", "prime256v1", 256},
		{CurveP384, "p384", "ECC-P384", "secp384r1", 384},
		{CurveP521, "p521", "ECC-P521", "secp521r1", 521},
	}
	for _, test := range curves {
		if test.curve.Name() != test.name || test.curve.Label() != test.label ||
			test.curve.OpenSSLName() != test.openssl {
			t.Errorf("curve %d names = %q %q %q", test.curve,
				test.curve.Name(), test.curve.Label(), test.curve.OpenSSLName())
		}
		if parsed, ok := ParseCurve(test.name); !ok || parsed != test.curve {
			t.Errorf("ParseCurve(%q) = %v, %v", test.name, parsed, ok)
		}
		if test.curve.EllipticCurve().Params().BitSize != test.bits {
			t.Errorf("%s bit size = %d", test.name, test.curve.EllipticCurve().Params().BitSize)
		}
	}
	if _, ok := ParseCurve("p224"); ok {
		t.Error("p224 accepted")
	}

	sets := []struct {
		set   ParameterSet
		label string
		bits  int
	}{
		{MLDSA44, "ML-DSA-44", 1312},
		{MLDSA65, "ML-DSA-65", 1952},
		{MLDSA87, "ML-DSA-87", 2592},
	}
	for _, test := range sets {
		if test.set.Label() != test.label {
			t.Errorf("%d label = %q", test.set, test.set.Label())
		}
		if got := test.set.Parameters().PublicKeySize(); got != test.bits {
			t.Errorf("%s public key size = %d", test.label, got)
		}
	}
}

func TestHashes(t *testing.T) {
	hashes := []struct {
		text string
		hash crypto.Hash
	}{
		{"sha1", crypto.SHA1},
		{"SHA256", crypto.SHA256},
		{"Sha384", crypto.SHA384},
		{"sha512", crypto.SHA512},
	}
	for _, test := range hashes {
		parsed, ok := ParseHash(test.text)
		if !ok || parsed != test.hash {
			t.Errorf("ParseHash(%q) = %v, %v", test.text, parsed, ok)
		}
		if name := HashName(test.hash); name != lowercaseHash(test.hash) {
			t.Errorf("HashName(%v) = %q", test.hash, name)
		}
	}
	if _, ok := ParseHash("md5"); ok {
		t.Error("md5 accepted")
	}
	if HashName(crypto.MD5) != "" {
		t.Errorf("HashName(md5) = %q", HashName(crypto.MD5))
	}
}

func lowercaseHash(hash crypto.Hash) string {
	switch hash {
	case crypto.SHA1:
		return "sha1"
	case crypto.SHA256:
		return "sha256"
	case crypto.SHA384:
		return "sha384"
	case crypto.SHA512:
		return "sha512"
	}
	return ""
}

func TestAlgorithmLabels(t *testing.T) {
	p256 := curveParams(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	p384 := curveParams(t, asn1.ObjectIdentifier{1, 3, 132, 0, 34})
	p521 := curveParams(t, asn1.ObjectIdentifier{1, 3, 132, 0, 35})
	objects := []struct {
		object KeyObject
		want   string
		curve  Curve
		known  bool
	}{
		{KeyObject{Type: KeyRSA, RSABits: 3072}, "RSA3072", 0, false},
		{KeyObject{Type: KeyRSA}, "RSA-UNKNOWN", 0, false},
		{KeyObject{Type: KeyMLDSA, ParameterSet: MLDSA65}, "ML-DSA-65", 0, false},
		{KeyObject{Type: KeyEC, ECParams: p256}, "ECC-P256", CurveP256, true},
		{KeyObject{Type: KeyEC, ECParams: p384}, "ECC-P384", CurveP384, true},
		{KeyObject{Type: KeyEC, ECParams: p521}, "ECC-P521", CurveP521, true},
		{KeyObject{Type: KeyEC, ECParams: []byte{1}}, "ECC-UNKNOWN", 0, false},
		{KeyObject{Type: KeyEC}, "ECC-UNKNOWN", 0, false},
	}
	for _, test := range objects {
		if got := test.object.AlgorithmLabel(); got != test.want {
			t.Errorf("AlgorithmLabel(%+v) = %q, want %q", test.object, got, test.want)
		}
		curve, ok := test.object.Curve()
		if ok != test.known || (ok && curve != test.curve) {
			t.Errorf("Curve(%+v) = %v, %v", test.object, curve, ok)
		}
	}

	info := []struct {
		info KeyInfo
		want string
	}{
		{KeyInfo{Type: KeyRSA, RSABits: 2048}, "RSA2048"},
		{KeyInfo{Type: KeyRSA}, "RSA-UNKNOWN"},
		{KeyInfo{Type: KeyMLDSA, ParameterSet: MLDSA87}, "ML-DSA-87"},
		{KeyInfo{Type: KeyEC, Curve: CurveP384}, "ECC-P384"},
	}
	for _, test := range info {
		if got := test.info.AlgorithmLabel(); got != test.want {
			t.Errorf("KeyInfo AlgorithmLabel(%+v) = %q, want %q", test.info, got, test.want)
		}
	}
}

func TestEqualPublicKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	otherRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	otherDSA, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	if !EqualPublicKey(&rsaKey.PublicKey, &rsaKey.PublicKey) ||
		!EqualPublicKey(&ecKey.PublicKey, &ecKey.PublicKey) ||
		!EqualPublicKey(dsaKey.PublicKey(), dsaKey.PublicKey()) {
		t.Error("identical keys compared unequal")
	}
	if EqualPublicKey(&rsaKey.PublicKey, &otherRSA.PublicKey) ||
		EqualPublicKey(&ecKey.PublicKey, &otherEC.PublicKey) ||
		EqualPublicKey(dsaKey.PublicKey(), otherDSA.PublicKey()) {
		t.Error("different keys compared equal")
	}
	if EqualPublicKey(nil, nil) || EqualPublicKey(&rsaKey.PublicKey, nil) ||
		EqualPublicKey(&rsaKey.PublicKey, &ecKey.PublicKey) ||
		EqualPublicKey("string", "string") {
		t.Error("mixed keys compared equal")
	}
}

func TestIsVerify(t *testing.T) {
	wrapped := fmt.Errorf("operation: %w", ErrVerify)
	if !IsVerify(ErrVerify) || !IsVerify(wrapped) {
		t.Error("ErrVerify not recognized")
	}
	if IsVerify(ErrSign) || IsVerify(nil) {
		t.Error("other error recognized as verification failure")
	}
}

func TestVerifyMessageRejectsUnavailableHash(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &Signer{info: &KeyInfo{Public: key.Public()}}
	for _, hash := range []crypto.Hash{0, crypto.MD5SHA1} {
		if err := signer.VerifyMessage([]byte("message"), hash, []byte{1}); err == nil {
			t.Errorf("hash %v accepted", hash)
		}
	}
	if err := signer.VerifyMessage([]byte("message"), crypto.SHA256, []byte{1}); err == nil {
		t.Error("invalid signature accepted")
	}
}

// TestDigestInfoPrefix pins the PKCS #1 v1.5 DigestInfo prefixes to RFC 8017
// Appendix B.1.  Verifiers compare these bytes exactly, so using the
// sha256WithRSAEncryption OID here produces signatures that no standard
// verifier accepts.
func TestDigestInfoPrefix(t *testing.T) {
	cases := []struct {
		hash   crypto.Hash
		prefix string
	}{
		{crypto.SHA1, "3021300906052b0e03021a05000414"},
		{crypto.SHA256, "3031300d060960864801650304020105000420"},
		{crypto.SHA384, "3041300d060960864801650304020205000430"},
		{crypto.SHA512, "3051300d060960864801650304020305000440"},
	}
	for _, test := range cases {
		oid, ok := hashOID(test.hash)
		if !ok {
			t.Errorf("hashOID(%v) is not supported", test.hash)
			continue
		}
		digest := make([]byte, test.hash.Size())
		encoded, err := asn1.Marshal(DigestInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oid,
				Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
			},
			Digest: digest,
		})
		if err != nil {
			t.Fatalf("asn1.Marshal(%v): %v", test.hash, err)
		}
		prefix, err := hex.DecodeString(test.prefix)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(encoded, prefix) || len(encoded) != len(prefix)+test.hash.Size() {
			t.Errorf("%v DigestInfo = %x, want %s", test.hash, encoded, test.prefix)
		}
	}
}

func TestECPoint(t *testing.T) {
	expectedLength := 1 + 2*((elliptic.P256().Params().BitSize+7)/8)
	point := make([]byte, expectedLength)
	point[0] = 4
	for index := 1; index < len(point); index++ {
		point[index] = byte(index)
	}
	wrapped, err := asn1.Marshal(point)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ecPoint(wrapped, expectedLength)
	if err != nil || !bytes.Equal(decoded, point) {
		t.Fatalf("DER OCTET STRING: point %x error %v", decoded, err)
	}

	// Some modules return the uncompressed point without the ASN.1 wrapper.
	// A raw point whose second byte happens to be a valid DER length must not
	// be truncated to that length.
	raw := make([]byte, expectedLength)
	raw[0] = 4
	raw[1] = byte(expectedLength - 2)
	for index := 2; index < len(raw); index++ {
		raw[index] = 7
	}
	decoded, err = ecPoint(raw, expectedLength)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("raw point: %x error %v", decoded, err)
	}
}

// The same PKCS #11 library reached through a different spelling or a
// symlink must share one registry entry, initialization and reference count.
func TestCanonicalModulePath(t *testing.T) {
	directory := t.TempDir()
	library := filepath.Join(directory, "libpkcs11.so")
	if err := os.WriteFile(library, []byte("not a real module"), 0o600); err != nil {
		t.Fatal(err)
	}
	spelled := filepath.Join(directory, ".", "libpkcs11.so")
	if canonicalModulePath(spelled) != canonicalModulePath(library) {
		t.Errorf("redundant path %q = %q, want %q",
			spelled, canonicalModulePath(spelled), canonicalModulePath(library))
	}
	symlink := filepath.Join(directory, "libpkcs11-link.so")
	if err := os.Symlink(library, symlink); err == nil {
		if canonicalModulePath(symlink) != canonicalModulePath(library) {
			t.Errorf("symlink = %q, want %q",
				canonicalModulePath(symlink), canonicalModulePath(library))
		}
	}
}

func TestManagerProviderLookup(t *testing.T) {
	manager := NewManager([]Provider{
		{Name: "one", Library: "/lib/one.so", Model: "Model A", Serial: "s1"},
		{Name: ""},
	})
	defer manager.Close()

	provider, err := manager.Provider("one")
	if err != nil {
		t.Fatalf("Provider: %v", err)
	}
	if provider.Library != "/lib/one.so" || provider.Model != "Model A" || provider.Serial != "s1" {
		t.Errorf("provider = %+v", provider)
	}
	if _, err := manager.Provider("missing"); err == nil {
		t.Error("missing provider accepted")
	}
}
