/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package hsm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// softHSM initializes a temporary SoftHSM token and returns the module path,
// token label and user PIN.  The test is skipped when SoftHSM is not
// installed, so the regular test suite still runs on hosts without it.
func softHSM(t *testing.T) (library, label, pin string) {
	t.Helper()
	if testing.Short() {
		t.Skip("SoftHSM integration test skipped in -short mode")
	}
	util, err := exec.LookPath("softhsm2-util")
	if err != nil {
		t.Skip("softhsm2-util is not installed")
	}
	library = os.Getenv("ANYCA_SOFTHSM_LIB")
	if library == "" {
		for _, candidate := range []string{
			"/usr/lib/softhsm/libsofthsm2.so",
			"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
			"/usr/local/lib/softhsm/libsofthsm2.so",
			"/opt/homebrew/lib/softhsm/libsofthsm2.so",
			"/usr/local/opt/softhsm/lib/softhsm/libsofthsm2.so",
		} {
			if _, err := os.Stat(candidate); err == nil {
				library = candidate
				break
			}
		}
	}
	if library == "" {
		t.Skip("libsofthsm2.so was not found; set ANYCA_SOFTHSM_LIB")
	}

	directory := t.TempDir()
	tokenDirectory := filepath.Join(directory, "tokens")
	if err := os.MkdirAll(tokenDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(directory, "softhsm2.conf")
	configText := fmt.Sprintf("directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n", tokenDirectory)
	if err := os.WriteFile(config, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", config)

	label = "anyca-test"
	pin = "1234"
	command := exec.Command(util, "--init-token", "--free",
		"--label", label, "--so-pin", "12345678", "--pin", pin)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("softhsm2-util --init-token: %v\n%s", err, output)
	}
	return library, label, pin
}

func openSoftHSMToken(t *testing.T) *Token {
	t.Helper()
	library, label, pin := softHSM(t)
	manager := NewManager([]Provider{{Name: "softhsm", Library: library}})
	t.Cleanup(manager.Close)
	token, err := manager.OpenToken("softhsm", label, pin)
	if err != nil {
		t.Fatalf("OpenToken: %v", err)
	}
	return token
}

func TestSoftHSMKeyLifecycle(t *testing.T) {
	token := openSoftHSMToken(t)

	if token.TokenLabel() != "anyca-test" {
		t.Errorf("TokenLabel = %q", token.TokenLabel())
	}
	if !token.Login() {
		t.Error("token was not logged in")
	}
	moduleInfo, err := token.ModuleInfo()
	if err != nil {
		t.Fatalf("ModuleInfo: %v", err)
	}
	if moduleInfo.Manufacturer == "" {
		t.Error("ModuleInfo returned an empty manufacturer")
	}
	tokenInfo, err := token.TokenInfo()
	if err != nil {
		t.Fatalf("TokenInfo: %v", err)
	}
	if tokenInfo.Label != "anyca-test" {
		t.Errorf("TokenInfo.Label = %q", tokenInfo.Label)
	}

	if err := token.GenerateRSA(2048, "rsa-key"); err != nil {
		t.Fatalf("GenerateRSA: %v", err)
	}
	rsaInfo, err := token.PublicKey("rsa-key")
	if err != nil {
		t.Fatalf("PublicKey(rsa): %v", err)
	}
	if rsaInfo.Type != KeyRSA {
		t.Errorf("RSA key type = %v", rsaInfo.Type)
	}
	if publicKey, ok := rsaInfo.Public.(*rsa.PublicKey); !ok || publicKey.N.BitLen() != 2048 {
		t.Errorf("RSA public key = %T %v", rsaInfo.Public, rsaInfo.Public)
	}
	rsaSigner, err := token.Signer("rsa-key")
	if err != nil {
		t.Fatalf("Signer(rsa): %v", err)
	}
	message := []byte("AnyCA SoftHSM integration test")
	rsaSignature, err := rsaSigner.SignMessage(message, crypto.SHA256)
	if err != nil {
		t.Fatalf("RSA SignMessage: %v", err)
	}
	if err := rsaSigner.VerifyMessage(message, crypto.SHA256, rsaSignature); err != nil {
		t.Errorf("RSA VerifyMessage: %v", err)
	}

	if err := token.GenerateEC(CurveP256, "ec-key"); err != nil {
		t.Fatalf("GenerateEC: %v", err)
	}
	ecInfo, err := token.PublicKey("ec-key")
	if err != nil {
		t.Fatalf("PublicKey(ec): %v", err)
	}
	if ecInfo.Type != KeyEC || ecInfo.Curve != CurveP256 {
		t.Errorf("EC key info = %+v", ecInfo)
	}
	if publicKey, ok := ecInfo.Public.(*ecdsa.PublicKey); !ok || publicKey.Curve.Params().BitSize != 256 {
		t.Errorf("EC public key = %T", ecInfo.Public)
	}
	ecSigner, err := token.Signer("ec-key")
	if err != nil {
		t.Fatalf("Signer(ec): %v", err)
	}
	ecSignature, err := ecSigner.SignMessage(message, crypto.SHA256)
	if err != nil {
		t.Fatalf("EC SignMessage: %v", err)
	}
	if err := ecSigner.VerifyMessage(message, crypto.SHA256, ecSignature); err != nil {
		t.Errorf("EC VerifyMessage: %v", err)
	}

	objects, err := token.ListKeyObjects()
	if err != nil {
		t.Fatalf("ListKeyObjects: %v", err)
	}
	if len(objects) < 2 {
		t.Errorf("ListKeyObjects returned %d objects, want at least 2", len(objects))
	}

	if err := token.GenerateEC(CurveP256, "ec-key"); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate GenerateEC = %v, want ErrDuplicate", err)
	}

	digest, err := token.Digest(crypto.SHA256, message)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	wantDigest := sha256.Sum256(message)
	if string(digest) != string(wantDigest[:]) {
		t.Errorf("Digest = %x, want %x", digest, wantDigest)
	}
	random, err := token.Random(32)
	if err != nil {
		t.Fatalf("Random: %v", err)
	}
	if len(random) != 32 {
		t.Errorf("Random returned %d bytes", len(random))
	}

	if err := token.DeleteKeyPair("rsa-key"); err != nil {
		t.Fatalf("DeleteKeyPair: %v", err)
	}
	exists, err := token.ExistsKey("rsa-key")
	if err != nil {
		t.Fatalf("ExistsKey: %v", err)
	}
	if exists {
		t.Error("deleted RSA key still exists")
	}
	if _, err := token.Signer("rsa-key"); err == nil {
		t.Error("Signer succeeded after the key was deleted")
	}
}

// TestSoftHSMConcurrentGenerateSameLabel is the regression test for the
// duplicate-label check running outside the token operation gate: concurrent
// generations in one process could both pass the check, and C_GenerateKeyPair
// has no atomic uniqueness constraint of its own.
func TestSoftHSMConcurrentGenerateSameLabel(t *testing.T) {
	token := openSoftHSMToken(t)
	const label = "concurrent-key"
	const workers = 8

	results := make([]error, workers)
	var wait sync.WaitGroup
	wait.Add(workers)
	for index := 0; index < workers; index++ {
		go func(index int) {
			defer wait.Done()
			results[index] = token.GenerateEC(CurveP256, label)
		}(index)
	}
	wait.Wait()

	succeeded := 0
	for index, err := range results {
		switch {
		case err == nil:
			succeeded++
		case !errors.Is(err, ErrDuplicate):
			t.Errorf("worker %d: %v, want ErrDuplicate", index, err)
		}
	}
	if succeeded != 1 {
		t.Errorf("%d concurrent generations succeeded, want exactly 1", succeeded)
	}
	if err := token.DeleteKeyPair(label); err != nil {
		t.Fatalf("DeleteKeyPair: %v", err)
	}
	exists, err := token.ExistsKey(label)
	if err != nil {
		t.Fatalf("ExistsKey: %v", err)
	}
	if exists {
		t.Error("the key still exists after DeleteKeyPair")
	}
}

// TestSoftHSMRSAX509Signature signs a certificate through crypto/x509 and
// verifies it with the standard library.  This checks that the DigestInfo the
// token signs interoperates with ordinary X.509 verifiers, not just with our
// own VerifyMessage.
func TestSoftHSMRSAX509Signature(t *testing.T) {
	token := openSoftHSMToken(t)
	if err := token.GenerateRSA(2048, "rsa-cert"); err != nil {
		t.Fatalf("GenerateRSA: %v", err)
	}
	signer, err := token.Signer("rsa-cert")
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AnyCA SoftHSM test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if certificate.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("SignatureAlgorithm = %v, want SHA256WithRSA", certificate.SignatureAlgorithm)
	}
	if err := certificate.CheckSignature(certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate, certificate.Signature); err != nil {
		t.Errorf("CheckSignature: %v", err)
	}
}

func TestSoftHSMSetPIN(t *testing.T) {
	token := openSoftHSMToken(t)
	if err := token.GenerateEC(CurveP256, "pin-key"); err != nil {
		t.Fatalf("GenerateEC: %v", err)
	}
	if err := token.SetPIN("1234", "4321"); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}
	// The cached PIN must be updated, so the next operation logs in with the
	// new PIN instead of the old one.
	signer, err := token.Signer("pin-key")
	if err != nil {
		t.Fatalf("Signer after SetPIN: %v", err)
	}
	signature, err := signer.SignMessage([]byte("after pin change"), crypto.SHA256)
	if err != nil {
		t.Fatalf("SignMessage after SetPIN: %v", err)
	}
	if err := signer.VerifyMessage([]byte("after pin change"), crypto.SHA256, signature); err != nil {
		t.Errorf("VerifyMessage after SetPIN: %v", err)
	}
}

// TestManagerCloseDuringOpenToken stresses the lifecycle interleaving that
// used to write to a nil module map.  It is inherently timing-dependent, but
// every iteration is safe: a panic fails the test and a clean error is
// acceptable.
func TestManagerCloseDuringOpenToken(t *testing.T) {
	library, label, pin := softHSM(t)
	for iteration := 0; iteration < 50; iteration++ {
		manager := NewManager([]Provider{{Name: "softhsm", Library: library}})
		start := make(chan struct{})
		var wait sync.WaitGroup
		wait.Add(2)
		go func() {
			defer wait.Done()
			<-start
			_, _ = manager.OpenToken("softhsm", label, pin)
		}()
		go func() {
			defer wait.Done()
			<-start
			manager.Close()
		}()
		close(start)
		wait.Wait()
		manager.Close()
	}
}

func TestRawModuleRejectsClosedManager(t *testing.T) {
	manager := NewManager(nil)
	manager.Close()
	_, err := manager.rawModule("/nonexistent/libpkcs11.so")
	if err == nil {
		t.Fatal("rawModule on a closed manager succeeded")
	}
	if !strings.Contains(err.Error(), "manager is closed") {
		t.Fatalf("rawModule error = %v, want manager closed", err)
	}
}
