/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func TestDefaultCASubjectEscaping(t *testing.T) {
	subjects := []struct {
		name string
		want string
	}{
		{"root", "CN=root"},
		{"#root", "CN=\\#root"},
		{" root ", "CN=\\ root\\ "},
		{"a,b+c", "CN=a\\,b\\+c"},
		{"a\\b", "CN=a\\\\b"},
	}
	for _, test := range subjects {
		if got := defaultCASubject(test.name); got != test.want {
			t.Errorf("defaultCASubject(%q) = %q, want %q", test.name, got, test.want)
		}
	}

	// The generated subject text must round-trip through the DER parser with
	// the original common name, including leading and trailing spaces.
	for _, name := range []string{"#root", " root ", "a,b+c", "a\\b", "   "} {
		der, err := x509util.ParseSubject(defaultCASubject(name))
		if err != nil {
			t.Errorf("ParseSubject(defaultCASubject(%q)): %v", name, err)
			continue
		}
		var sequence pkix.RDNSequence
		if rest, err := asn1.Unmarshal(der, &sequence); err != nil || len(rest) != 0 {
			t.Errorf("defaultCASubject(%q): unmarshal: %v (%d rest)", name, err, len(rest))
			continue
		}
		if len(sequence) != 1 || len(sequence[0]) != 1 {
			t.Errorf("defaultCASubject(%q): got %d RDNs", name, len(sequence))
			continue
		}
		value, _ := sequence[0][0].Value.(string)
		if value != name {
			t.Errorf("defaultCASubject(%q) round-trips to %q", name, value)
		}
	}
}
