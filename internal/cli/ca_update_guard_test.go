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
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/store"
)

// testCARenewalDER builds a self-signed CA certificate for key and commonName.
// Reusing one key across certificates produces the renewal and subject-change
// cases; a second key produces the key-change case.
func testCARenewalDER(t *testing.T, serial int64, key *ecdsa.PrivateKey, commonName string) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestCAUpdateRejectsIdentityChange checks that replacing the stored CA
// certificate is limited to a renewal: a different key or subject is a new CA
// and must be created under a different name instead.
func TestCAUpdateRejectsIdentityChange(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "store.db")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	currentDER := testCARenewalDER(t, 1, key, "Test CA")
	writeDER := func(name string, der []byte) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, der, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	differentKeyPath := writeDER("different-key.der", testCARenewalDER(t, 2, otherKey, "Test CA"))
	subjectChangePath := writeDER("subject-change.der", testCARenewalDER(t, 3, key, "Renamed CA"))
	renewalPath := writeDER("renewal.der", testCARenewalDER(t, 4, key, "Test CA"))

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
		CACert:                currentDER,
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

	run := func(certPath string) (int, string) {
		var stderr bytes.Buffer
		a := &app{stdout: io.Discard, stderr: &stderr, databasePath: databasePath, hsmConfigPath: hsmPath}
		code := a.caUpdate(&caOptions{
			caName:     optionValue{text: "root", given: true},
			caCertPath: optionValue{text: certPath, given: true},
		})
		return code, stderr.String()
	}

	code, stderr := run(differentKeyPath)
	if code != 1 {
		t.Fatalf("caUpdate with a different key = %d, want 1", code)
	}
	if !strings.Contains(stderr, "different key") || !strings.Contains(stderr, "create a new CA") {
		t.Errorf("key-change diagnostic = %q", stderr)
	}
	if strings.Contains(stderr, "--allow-key-change") {
		t.Errorf("removed option is still mentioned: %q", stderr)
	}

	code, stderr = run(subjectChangePath)
	if code != 1 {
		t.Fatalf("caUpdate with a different subject = %d, want 1", code)
	}
	if !strings.Contains(stderr, "different subject") || !strings.Contains(stderr, "create a new CA") {
		t.Errorf("subject-change diagnostic = %q", stderr)
	}

	// A renewal that keeps the key and subject clears the identity guard and
	// fails only because this configuration has no usable HSM.
	code, stderr = run(renewalPath)
	if code != 1 {
		t.Fatalf("caUpdate with a valid renewal = %d, want the HSM failure", code)
	}
	if strings.Contains(stderr, "different key") || strings.Contains(stderr, "different subject") {
		t.Errorf("valid renewal rejected as an identity change: %q", stderr)
	}
	if !strings.Contains(stderr, "HSM_ERR_MODULE_INIT") {
		t.Errorf("renewal did not reach the HSM key check: %q", stderr)
	}
}
