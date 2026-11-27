/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// TestCAUpdateSignerDigestReissues checks that changing only the OCSP signer
// hash algorithm goes through the reissue path instead of silently storing
// a digest that is never applied.
func TestCAUpdateSignerDigestReissues(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	builder := cert.NewBuilder()
	if err := builder.SetSubject("CN=Root,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(key.Public()); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddKeyUsage(x509util.KUKeyCertSign | x509util.KUCRLSign | x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	caDER, err := builder.Create(key, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	databasePath := filepath.Join(directory, "store.db")
	database, err := store.Open(databasePath)
	if err != nil {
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

	var stdout, stderr bytes.Buffer
	a := &app{stdout: &stdout, stderr: &stderr, databasePath: databasePath, hsmConfigPath: hsmPath}
	options := &caOptions{
		caName:     optionValue{text: "root", given: true},
		signerHash: optionValue{text: "sha256", given: true},
	}
	if code := a.caUpdate(options); code != 1 {
		t.Fatalf("caUpdate with a digest change = %d, want 1 (the HSM is missing)", code)
	}
	if strings.Contains(stdout.String(), "Updated CA") {
		t.Errorf("update reported success without reissuing: %q", stdout.String())
	}

	database, err = store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	stored, err := database.GetCAConfig("root")
	if err != nil {
		t.Fatal(err)
	}
	if stored.OCSPSignerDigest != store.DefaultOCSPSignerDigest {
		t.Errorf("stored digest = %q, want the unchanged default %q",
			stored.OCSPSignerDigest, store.DefaultOCSPSignerDigest)
	}
}
