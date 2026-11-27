/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package ca

import "testing"

func TestDefaultOCSPSignerSubject(t *testing.T) {
	cases := map[string]string{
		"root":     "CN=root OCSP Signer",
		"a,b":      `CN=a\,b OCSP Signer`,
		"a+b":      `CN=a\+b OCSP Signer`,
		"a=b":      `CN=a\=b OCSP Signer`,
		"#hash":    `CN=\#hash OCSP Signer`,
		" leading": `CN=\ leading OCSP Signer`,
	}
	for name, want := range cases {
		got, err := DefaultOCSPSignerSubject(name)
		if err != nil {
			t.Errorf("DefaultOCSPSignerSubject(%q): %v", name, err)
			continue
		}
		if got != want {
			t.Errorf("DefaultOCSPSignerSubject(%q) = %q, want %q", name, got, want)
		}
	}
	if _, err := DefaultOCSPSignerSubject(""); err == nil {
		t.Error("empty CA name accepted")
	}
}
