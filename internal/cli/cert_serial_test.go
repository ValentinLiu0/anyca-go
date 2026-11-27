/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/store"
)

// TestExplicitSerialAvailable checks that issuing with an explicitly requested
// serial is refused when the CA already records it, while unused serials are
// accepted.
func TestExplicitSerialAvailable(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	caDER := testCAIdentityDER(t, 42)
	identity, err := ca.ParseIdentity(caDER, "root")
	if err != nil {
		t.Fatal(err)
	}
	hash := identity.SPKIHash()
	caID, err := database.RegisterCA("root", hash[:])
	if err != nil {
		t.Fatal(err)
	}
	serial := []byte{0x01, 0x02}
	if err := database.AddCertificate(caID, store.Certificate{
		Serial:   serial,
		NotAfter: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	a := &app{stdout: &bytes.Buffer{}, stderr: &stderr}
	configuration := &store.CAConfig{Name: "root", CACert: caDER}

	if a.explicitSerialAvailable(database, configuration, serial) {
		t.Fatal("an already recorded serial was accepted")
	}
	if !strings.Contains(stderr.String(), "already recorded") {
		t.Errorf("diagnostic = %q", stderr.String())
	}

	stderr.Reset()
	if !a.explicitSerialAvailable(database, configuration, []byte{0x01, 0x03}) {
		t.Fatalf("an unused serial was rejected: %s", stderr.String())
	}
}
