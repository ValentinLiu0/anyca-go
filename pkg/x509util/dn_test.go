/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestParseSubject(t *testing.T) {
	der, err := ParseSubject("CN=Example,O=AnyCA,C=CN")
	if err != nil {
		t.Fatal(err)
	}
	var sequence pkix.RDNSequence
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal: %v (%d rest)", err, len(rest))
	}
	expected := []struct {
		oid  asn1.ObjectIdentifier
		text string
		tag  int
	}{
		{OIDCommonName, "Example", 12},
		{OIDOrganizationName, "AnyCA", 12},
		{OIDCountryName, "CN", 19},
	}
	if len(sequence) != len(expected) {
		t.Fatalf("got %d RDNs, want %d", len(sequence), len(expected))
	}
	for i, want := range expected {
		if len(sequence[i]) != 1 {
			t.Fatalf("RDN %d has %d attributes", i, len(sequence[i]))
		}
		atv := sequence[i][0]
		if !atv.Type.Equal(want.oid) {
			t.Errorf("RDN %d OID = %v, want %v", i, atv.Type, want.oid)
		}
		raw, ok := atv.Value.(string)
		if !ok {
			t.Fatalf("RDN %d value type %T", i, atv.Value)
		}
		if raw != want.text {
			t.Errorf("RDN %d value = %q, want %q", i, raw, want.text)
		}
	}
	// The DER must preserve the PrintableString for C.
	if !strings.Contains(strings.ToLower(hex(der)), "1302") {
		t.Errorf("countryName is not a PrintableString: %x", der)
	}
}

func TestParseSubjectMultiValuedRDN(t *testing.T) {
	der, err := ParseSubject("cn=Example+ou=Unit,o=AnyCA")
	if err != nil {
		t.Fatal(err)
	}
	var sequence pkix.RDNSequence
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unmarshal: %v (%d rest)", err, len(rest))
	}
	if len(sequence) != 2 {
		t.Fatalf("got %d RDNs, want 2", len(sequence))
	}
	if len(sequence[0]) != 2 {
		t.Fatalf("first RDN has %d attributes, want 2", len(sequence[0]))
	}
	expected := []struct {
		oid  asn1.ObjectIdentifier
		text string
	}{
		// DER sorts SET OF members by their complete encoding.  With these
		// values the shorter OU value sorts before CN.
		{OIDOrganizationalUnit, "Unit"},
		{OIDCommonName, "Example"},
	}
	for i, want := range expected {
		atv := sequence[0][i]
		if !atv.Type.Equal(want.oid) {
			t.Errorf("attribute %d OID = %v, want %v", i, atv.Type, want.oid)
		}
		if value, _ := atv.Value.(string); value != want.text {
			t.Errorf("attribute %d value = %q, want %q", i, atv.Value, want.text)
		}
	}
	// Lowercase "o" is accepted and still uses the default UTF8String.
	organization := sequence[1][0]
	if !organization.Type.Equal(OIDOrganizationName) {
		t.Errorf("organization OID = %v", organization.Type)
	}
	if value, _ := organization.Value.(string); value != "AnyCA" {
		t.Errorf("organization value = %q", organization.Value)
	}
}

func TestParseSubjectErrors(t *testing.T) {
	for _, text := range []string{
		"", "/", "CN=", "=x", "CN", "CN=a,", "CN=a,,O=b", "XX=a", "CN=a\\",
	} {
		if _, err := ParseSubject(text); err == nil {
			t.Errorf("ParseSubject(%q) succeeded", text)
		}
	}
	if _, err := ParseSubject("/CN=Example/O=AnyCA"); err != nil {
		t.Errorf("slash form: %v", err)
	}
}

func hex(data []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(data)*2)
	for i, b := range data {
		out[2*i] = digits[b>>4]
		out[2*i+1] = digits[b&0xf]
	}
	return string(out)
}

func TestParseSubjectHexEscapes(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"CN=a\\2Cb", "a,b"},
		{"CN=a\\2cb", "a,b"},
		{"CN=\\e4\\b8\\ad", "中"},
		{"CN=tail\\ ", "tail "},
		{"CN=\\ lead", " lead"},
		{"CN=a\\zb", "azb"},
	}
	for _, test := range cases {
		der, err := ParseSubject(test.text)
		if err != nil {
			t.Errorf("ParseSubject(%q): %v", test.text, err)
			continue
		}
		var sequence pkix.RDNSequence
		if rest, err := asn1.Unmarshal(der, &sequence); err != nil || len(rest) != 0 {
			t.Errorf("ParseSubject(%q): unmarshal: %v (%d rest)", test.text, err, len(rest))
			continue
		}
		value, _ := sequence[0][0].Value.(string)
		if value != test.want {
			t.Errorf("ParseSubject(%q) = %q, want %q", test.text, value, test.want)
		}
	}
}

func TestParseSubjectRejectsInvalidStringValues(t *testing.T) {
	// countryName is a PrintableString, emailAddress an IA5String, and
	// commonName a UTF8String; each value violates its type.
	for _, text := range []string{
		"C=\\e4\\b8\\ad",
		"emailAddress=\\c3\\bc",
		"CN=\\ff",
	} {
		if _, err := ParseSubject(text); err == nil {
			t.Errorf("ParseSubject(%q) accepted an invalid string value", text)
		}
	}
}
