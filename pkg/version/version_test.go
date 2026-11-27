/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package version

import (
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	if Version != "0.1.0" {
		t.Errorf("Version = %q", Version)
	}
	if Revision == "" {
		t.Fatal("Revision is empty")
	}
	if Revision != "unknown" {
		if len(Revision) > 7 {
			t.Errorf("revision hash %q is longer than 7 characters", Revision)
		}
		for _, c := range Revision {
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Errorf("revision hash %q is not hexadecimal", Revision)
				break
			}
		}
	}
	if got, want := String(), Version+"-"+Revision; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}
