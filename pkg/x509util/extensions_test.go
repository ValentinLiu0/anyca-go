/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestValidateAccessURI(t *testing.T) {
	valid := []string{
		"http://example.test/ca.crt",
		"https://example.test/ocsp/ca",
		"ldap://example.test/cn=CA",
		"urn:example:ca",
	}
	for _, uri := range valid {
		if err := ValidateAccessURI(uri); err != nil {
			t.Errorf("ValidateAccessURI(%q) = %v", uri, err)
		}
	}

	invalid := []string{
		"",
		"relative/path",
		"/absolute/path",
		"http://exa mple.test/ca",
		"http://\xe4\xbe\x8b.test/ca",
		"http://example.test/\x00",
		"http://example.test/\x1b",
		"http://[" + strings.Repeat("a", maxAccessURILength) + "]",
	}
	for _, uri := range invalid {
		if err := ValidateAccessURI(uri); err == nil {
			t.Errorf("ValidateAccessURI(%q) accepted", uri)
		}
	}
}

func TestAccessExtensionURIValidation(t *testing.T) {
	if _, _, err := AuthorityInfoAccess([]string{"relative"}, nil); err == nil {
		t.Error("AIA accepted a relative issuer URI")
	}
	if _, _, err := AuthorityInfoAccess(nil, []string{"http://\xe4\xbe\x8b.test"}); err == nil {
		t.Error("AIA accepted a non-ASCII OCSP URI")
	}
	if _, _, err := CRLDistributionPoints([]string{"relative"}); err == nil {
		t.Error("CRLDP accepted a relative URI")
	}
	if _, _, err := CRLDistributionPoints(nil); err != nil {
		t.Errorf("empty CRLDP = %v", err)
	}
	if _, err := CertificatePolicies([]Policy{{
		OID:    asn1.ObjectIdentifier{2, 23, 140, 1, 4, 1},
		CPSURI: "relative",
	}}); err == nil {
		t.Error("certificate policy accepted a relative CPS URI")
	}
}

func TestParseBasicConstraintsSemantics(t *testing.T) {
	if present, isCA, err := ParseBasicConstraints([]byte{0x30, 0x00}); err != nil || !present || isCA {
		t.Errorf("empty basicConstraints = %v %v %v", present, isCA, err)
	}

	type constraints struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional"`
	}
	withPathLen, err := asn1.Marshal(constraints{IsCA: true, MaxPathLen: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, isCA, err := ParseBasicConstraints(withPathLen); err != nil || !isCA {
		t.Errorf("cA=true pathLen=5 = %v %v", isCA, err)
	}

	leafWithPathLen, err := asn1.Marshal(constraints{IsCA: false, MaxPathLen: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseBasicConstraints(leafWithPathLen); err == nil {
		t.Error("cA=false pathLen=5 accepted")
	}

	negativePathLen := []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0xfb}
	if _, _, err := ParseBasicConstraints(negativePathLen); err == nil {
		t.Error("negative pathLen accepted")
	}

	// encoding/asn1 treats an explicit -1 pathLenConstraint as absent when
	// decoding into an int, so verify the raw encoding is rejected.
	explicitMinusOne := []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0xff}
	if _, _, err := ParseBasicConstraints(explicitMinusOne); err == nil {
		t.Error("explicit pathLen -1 accepted")
	}

	if _, _, err := ParseBasicConstraints([]byte{0x30, 0x01, 0x00}); err == nil {
		t.Error("malformed basicConstraints accepted")
	}
}

func TestValidateSubjectAltName(t *testing.T) {
	names, err := asn1.Marshal([]asn1.RawValue{
		{Class: 2, Tag: 2, Bytes: []byte("example.test")},
		{Class: 2, Tag: 6, Bytes: []byte("http://example.test/ca")},
		{Class: 2, Tag: 6, Bytes: []byte("spiffe://example.test/workload")},
		{Class: 2, Tag: 7, Bytes: []byte{192, 0, 2, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSubjectAltName(names); err != nil {
		t.Errorf("valid SAN rejected: %v", err)
	}

	invalid := [][]byte{
		{0x30, 0x02, 0x89, 0x00},                               // tag 9
		{0x30, 0x02, 0xa2, 0x00},                               // constructed dNSName
		{0x30, 0x08, 0x86, 0x06, 'r', 'e', 'l', 'a', 't', 'e'}, // relative URI
		{0x30, 0x04, 0x87, 0x02, 1, 2},                         // short IP address
	}
	for _, value := range invalid {
		if err := ValidateSubjectAltName(value); err == nil {
			t.Errorf("invalid SAN %x accepted", value)
		}
	}
	if err := ValidateSubjectAltName([]byte{0x30, 0x00}); err == nil {
		t.Error("empty SAN accepted")
	}
}

func TestValidateSubjectAltNameEntryContents(t *testing.T) {
	// The [0] tag replaces the OtherName SEQUENCE tag (IMPLICIT tagging), so
	// the value is type-id followed by the [0] EXPLICIT value.  OpenSSL
	// encodes it this way.  encoding/asn1 ignores an explicit tag on a
	// RawValue, so assemble the wrapper directly.
	otherName := func(t *testing.T, typeID asn1.ObjectIdentifier, value []byte) []byte {
		t.Helper()
		oidDER, err := asn1.Marshal(typeID)
		if err != nil {
			t.Fatal(err)
		}
		inner, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		contents := append(append([]byte{}, oidDER...), 0xa0, byte(len(inner)))
		return append(contents, inner...)
	}
	otherNameWrapped := func(t *testing.T, typeID asn1.ObjectIdentifier, value []byte) []byte {
		t.Helper()
		contents := otherName(t, typeID, value)
		return append([]byte{0x30, byte(len(contents))}, contents...)
	}
	nameDER, err := asn1.Marshal(pkix.RDNSequence{{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "san.example.test"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	upn := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	// A valid SAN covering every tagged name form with checked contents.
	valid := []asn1.RawValue{
		{Class: 2, Tag: 1, Bytes: []byte("user@example.test")},
		{Class: 2, Tag: 0, IsCompound: true, Bytes: otherName(t, upn, []byte("upn"))},
		{Class: 2, Tag: 0, IsCompound: true, Bytes: otherNameWrapped(t, upn, []byte("upn"))},
		{Class: 2, Tag: 3, IsCompound: true, Bytes: []byte{0x06, 0x01, 0x2a}},
		{Class: 2, Tag: 5, IsCompound: true, Bytes: []byte{0xa1, 0x03, 0x0c, 0x01, 'x'}},
		{Class: 2, Tag: 4, IsCompound: true, Bytes: nameDER},
		{Class: 2, Tag: 8, Bytes: []byte{0x2b, 0x06, 0x01, 0x04, 0x01}},
	}
	value, err := asn1.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSubjectAltName(value); err != nil {
		t.Errorf("valid entry contents rejected: %v", err)
	}

	invalid := []asn1.RawValue{
		// NUL and non-ASCII bytes make different consumers disagree about
		// the name boundary.
		{Class: 2, Tag: 2, Bytes: []byte("a\x00b")},
		{Class: 2, Tag: 2, Bytes: []byte{0x80}},
		{Class: 2, Tag: 2, Bytes: []byte("a b")},
		{Class: 2, Tag: 1, Bytes: []byte("user@")},
		{Class: 2, Tag: 1, Bytes: []byte("@example.test")},
		{Class: 2, Tag: 1, Bytes: []byte("a@b@c")},
		{Class: 2, Tag: 0, IsCompound: true},                                  // empty otherName
		{Class: 2, Tag: 0, IsCompound: true, Bytes: []byte{0x05, 0x00}},       // not an OID
		{Class: 2, Tag: 0, IsCompound: true, Bytes: []byte{0x06, 0x01, 0x2a}}, // no value
		{Class: 2, Tag: 3, IsCompound: true},                                  // empty x400Address
		{Class: 2, Tag: 5, IsCompound: true, Bytes: []byte{0x30}},             // truncated
		{Class: 2, Tag: 4, IsCompound: true, Bytes: []byte{0x30, 0x00}},       // empty Name
		{Class: 2, Tag: 4, IsCompound: true, Bytes: []byte{0x05, 0x00}},       // not a Name
		{Class: 2, Tag: 8},                      // empty registeredID
		{Class: 2, Tag: 8, Bytes: []byte{0x80}}, // truncated OID
	}
	for _, entry := range invalid {
		encoded, err := asn1.Marshal([]asn1.RawValue{entry})
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateSubjectAltName(encoded); err == nil {
			t.Errorf("invalid SAN entry %+v accepted", entry)
		}
	}
}

func TestValidateSubjectAltNameOpenSSLOtherName(t *testing.T) {
	// OpenSSL encodes a UPN otherName SAN as one implicitly tagged [0]
	// entry containing the type-id OID and the [0] EXPLICIT value, with no
	// inner SEQUENCE (verified with openssl req -addext
	// "subjectAltName=otherName:1.3.6.1.4.1.311.20.2.3;UTF8:user@example.test").
	value := []byte{
		0x30, 0x23, 0xa0, 0x21, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82,
		0x37, 0x14, 0x02, 0x03, 0xa0, 0x13, 0x0c, 0x11, 'u', 's', 'e', 'r', '@',
		'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't',
	}
	if err := ValidateSubjectAltName(value); err != nil {
		t.Errorf("OpenSSL otherName rejected: %v", err)
	}
}

func TestEd25519PublicKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !SupportedPublicKey(public) {
		t.Error("Ed25519 public key not supported")
	}
	message := []byte("sign me")
	signature := ed25519.Sign(private, message)
	if err := VerifyData(public, 0, message, signature); err != nil {
		t.Errorf("Ed25519 signature rejected: %v", err)
	}
	if err := VerifyData(public, crypto.SHA256, message, signature); err == nil {
		t.Error("Ed25519 signature accepted with a hash")
	}
	if err := VerifyData(public, 0, []byte("other"), signature); err == nil {
		t.Error("Ed25519 signature accepted for another message")
	}
}
