/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdx509 "crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestParseOID(t *testing.T) {
	oid, err := ParseOID("serverAuth")
	if err != nil || !oid.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}) {
		t.Errorf("named OID = %v, %v", oid, err)
	}
	oid, err = ParseOID("1.2.3.4")
	if err != nil || !oid.Equal(asn1.ObjectIdentifier{1, 2, 3, 4}) {
		t.Errorf("numeric OID = %v, %v", oid, err)
	}
	for _, text := range []string{"", "unknown", "1..2", "1.2.3.", "3.1", "1.40"} {
		if _, err := ParseOID(text); err == nil {
			t.Errorf("ParseOID(%q) succeeded", text)
		}
	}
}

func TestSerial(t *testing.T) {
	for _, serial := range [][]byte{nil, {}, {0}, {0, 0}, bytes.Repeat([]byte{0xff}, MaxSerialLength+1)} {
		if err := ValidateSerial(serial); err == nil {
			t.Errorf("ValidateSerial(%x) succeeded", serial)
		}
	}
	if err := ValidateSerial([]byte{1}); err != nil {
		t.Errorf("ValidateSerial(01): %v", err)
	}

	serial, err := RandomSerial()
	if err != nil {
		t.Fatal(err)
	}
	if len(serial) != RandomSerialLength {
		t.Errorf("random serial length = %d", len(serial))
	}
	if err := ValidateSerial(serial); err != nil {
		t.Errorf("random serial invalid: %v", err)
	}

	parsed, err := ParseSerialHex("0x000102")
	if err != nil || !bytes.Equal(parsed, []byte{1, 2}) {
		t.Errorf("parsed serial = %x, %v", parsed, err)
	}
	if got := SerialHex(parsed); got != "0102" {
		t.Errorf("serial hex = %s", got)
	}
}

func TestDigestScheme(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scheme, err := SHA256.Scheme(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !scheme.OID.Equal(OIDECDSASHA256) || scheme.Hash != crypto.SHA256 ||
		scheme.X509 != stdx509.ECDSAWithSHA256 {
		t.Errorf("scheme = %+v", scheme)
	}
	if _, err := Digest(99).Scheme(key.Public()); err == nil {
		t.Error("unsupported digest accepted")
	}
}
