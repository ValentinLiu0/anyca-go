/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package pkcs11uri

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	uri, err := Parse("pkcs11:provider=softhsm;model=SoftHSM%20v2;serial=0123;token=Any%3BCA;object=root-key?pin-value=1234")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if uri.Provider != "softhsm" || uri.Model != "SoftHSM v2" || uri.Serial != "0123" ||
		uri.Token != "Any;CA" || uri.Object != "root-key" || uri.PIN != "1234" {
		t.Errorf("uri = %+v", uri)
	}
	if pin, err := uri.ResolvePIN(); err != nil || pin != "1234" {
		t.Errorf("ResolvePIN = %q, %v", pin, err)
	}

	uri, err = Parse("PKCS11:provider=p;token=t;object=o?pin-source=/run/pin")
	if err != nil {
		t.Fatalf("case-insensitive Parse: %v", err)
	}
	if uri.PINSource != "/run/pin" || uri.PIN != "" {
		t.Errorf("uri = %+v", uri)
	}

	uri, err = Parse("pkcs11:provider=p;type=private;manufacturer=vendor;token=t;object=o?pin-value=p")
	if err != nil {
		t.Fatalf("type Parse: %v", err)
	}
	if uri.Type != "private" || uri.Manufacturer != "vendor" {
		t.Errorf("uri = %+v", uri)
	}

	// RFC 7512 attribute names are case-insensitive.
	uri, err = Parse("pkcs11:Provider=p;TOKEN=t;Object=o?PIN-VALUE=p")
	if err != nil {
		t.Fatalf("mixed-case Parse: %v", err)
	}
	if uri.Provider != "p" || uri.Token != "t" || uri.Object != "o" || uri.PIN != "p" {
		t.Errorf("uri = %+v", uri)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"empty", "", "expected pkcs11"},
		{"wrong scheme", "p11:token=t", "expected pkcs11"},
		{"prefix only", "pkcs11:", "empty PKCS #11 URI"},
		{"missing token", "pkcs11:object=o?pin-value=p", "requires token, object"},
		{"missing object", "pkcs11:token=t?pin-value=p", "requires token, object"},
		{"missing pin", "pkcs11:token=t;object=o", "pin-value or pin-source"},
		{"both pins", "pkcs11:token=t;object=o?pin-value=p&pin-source=f", "mutually exclusive"},
		{"missing selector", "pkcs11:token=t;object=o?pin-value=p", "provider, model or serial"},
		{"unknown attribute", "pkcs11:provider=p;token=t;object=o;bogus=1?pin-value=p", "unknown attribute"},
		{"unknown query", "pkcs11:provider=p;token=t;object=o?pin-value=p&foo=1", "unknown query attribute"},
		{"duplicate", "pkcs11:provider=p;provider=q;token=t;object=o?pin-value=p", "duplicate attribute"},
		{"malformed", "pkcs11:provider=p;token;object=o?pin-value=p", "malformed attribute"},
		{"empty value", "pkcs11:provider=p;token=;object=o?pin-value=p", `empty value for "token"`},
		{"empty attribute in middle", "pkcs11:provider=p;token=t;;object=o?pin-value=p", "malformed attribute"},
		{"trailing separator", "pkcs11:provider=p;token=t;object=o;?pin-value=p", "empty attribute"},
		{"truncated escape", "pkcs11:provider=p;token=t;object=o%2?pin-value=p", "truncated %"},
		{"invalid escape", "pkcs11:provider=p;token=t;object=o%zz?pin-value=p", "invalid %"},
		{"nul escape", "pkcs11:provider=p;token=t;object=o%00?pin-value=p", "NUL"},
		{"public type", "pkcs11:provider=p;type=public;token=t;object=o?pin-value=p", "type must be private"},
	}
	for _, test := range cases {
		_, err := Parse(test.text)
		if err == nil {
			t.Errorf("%s: accepted", test.name)
			continue
		}
		if !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error %q does not contain %q", test.name, err, test.want)
		}
	}
}

func TestBuildRoundTrip(t *testing.T) {
	text := Build("softhsm", "Any CA", "root;key?1", "", "p&4 5%")
	uri, err := Parse(text)
	if err != nil {
		t.Fatalf("Parse(%q): %v", text, err)
	}
	if uri.Provider != "softhsm" || uri.Token != "Any CA" || uri.Object != "root;key?1" ||
		uri.PIN != "p&4 5%" {
		t.Errorf("round trip = %+v", uri)
	}

	text = Build("p", "t", "o", "/run/anyca/pin", "")
	if strings.Contains(text, "pin-value") || !strings.Contains(text, "pin-source=%2Frun%2Fanyca%2Fpin") {
		t.Errorf("built = %q", text)
	}
	if uri, err := Parse(text); err != nil || uri.PINSource != "/run/anyca/pin" {
		t.Errorf("pin-source round trip = %+v, %v", uri, err)
	}
}

func TestReadPINFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pin")
	if err := os.WriteFile(path, []byte("1234\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pin, err := ReadPINFile(path)
	if err != nil || pin != "1234" {
		t.Errorf("ReadPINFile = %q, %v", pin, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPINFile(path); err == nil {
		t.Error("group-readable PIN file accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPINFile(link); err == nil {
		t.Error("symlink accepted")
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPINFile(empty); err == nil {
		t.Error("empty PIN file accepted")
	}
	if _, err := ReadPINFile(dir); err == nil {
		t.Error("directory accepted")
	}
	if _, err := ReadPINFile(""); err == nil {
		t.Error("empty path accepted")
	}
}
