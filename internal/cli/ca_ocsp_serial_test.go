/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/store"
)

// TestCAOCSPRenewRejectsUsedSerial checks that 'ca ocsp-renew --serial'
// refuses a serial the CA already records, like 'cert issue' does.
func TestCAOCSPRenewRejectsUsedSerial(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "store.db")
	caDER := testCAIdentityDER(t, 7)
	identity, err := ca.ParseIdentity(caDER, "root")
	if err != nil {
		t.Fatal(err)
	}

	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	hash := identity.SPKIHash()
	caID, err := database.RegisterCA("root", hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AddCertificate(caID, store.Certificate{
		Serial:   []byte{0x01, 0x02},
		NotAfter: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	configuration := &store.CAConfig{
		Name:                  "root",
		HSMProvider:           "provider",
		TokenLabel:            "token",
		PIN:                   "1234",
		KeyLabel:              "key",
		CACert:                caDER,
		OCSPSignerTokenLabel:  "token",
		OCSPSignerPIN:         "1234",
		OCSPSignerKeyLabel:    "ocsp-key",
		OCSPSignerCert:        []byte{1},
		OCSPResponderEndpoint: "root",
	}
	if err := database.AddCAConfig(configuration); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	hsmPath := filepath.Join(directory, "hsm.yaml")
	if err := os.WriteFile(hsmPath, []byte(`hsm_providers:
  - name: provider
    library: /nonexistent
`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	a := &app{stdout: io.Discard, stderr: &stderr, databasePath: databasePath, hsmConfigPath: hsmPath}
	options := &caOCSPOptions{
		caName: optionValue{text: "root", given: true},
		serial: optionValue{text: "0102", given: true},
	}
	if code := a.caOCSPRenew(options); code != 1 {
		t.Fatalf("caOCSPRenew with a used serial = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "already recorded") {
		t.Errorf("diagnostic = %q", stderr.String())
	}

	// An unused serial passes the duplicate check and then fails at the
	// missing HSM, proving the check itself did not reject it.
	stderr.Reset()
	options.serial = optionValue{text: "0103", given: true}
	if code := a.caOCSPRenew(options); code != 1 {
		t.Fatalf("caOCSPRenew with an unused serial = %d, want the HSM failure", code)
	}
	if strings.Contains(stderr.String(), "already recorded") {
		t.Errorf("unused serial rejected: %q", stderr.String())
	}
}
