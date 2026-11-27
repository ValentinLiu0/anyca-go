/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/core"
	"github.com/ValentinLiu0/anyca/pkg/ocsp"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func testOCSPCA(t *testing.T) (*core.Core, *ca.CA, *core.ManagedCA) {
	t.Helper()
	cfg := &config.Config{
		Store: config.StoreConfig{Path: filepath.Join(t.TempDir(), "store.db")},
		HTTP:  config.HTTPConfig{Address: "127.0.0.1", Port: 18080},
		HSMProviders: []config.HSMProvider{
			{Name: "test", Library: "/nonexistent"},
		},
	}
	runtime, err := core.Open(cfg, core.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	builder := cert.NewBuilder()
	if err := builder.SetSubject("CN=OCSP Test CA"); err != nil {
		t.Fatal(err)
	}
	if err := builder.SetPublicKey(key.Public()); err != nil {
		t.Fatal(err)
	}
	if err := builder.AddSubjectKeyIdentifier(); err != nil {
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
	identity, err := ca.Load(caDER, nil, "root")
	if err != nil {
		t.Fatal(err)
	}
	hash := identity.SPKIHash()
	caID, err := runtime.Store().RegisterCA("root", hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Store().AddCertificate(caID, store.Certificate{
		Serial:   []byte{0x01, 0x02},
		NotAfter: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	return runtime, identity, &core.ManagedCA{Name: "root", CA: identity, StoreID: caID}
}

type testCertID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type testSingleRequest struct {
	CertID testCertID
}

type testTBSRequest struct {
	RequestList []testSingleRequest
}

type testOCSPRequest struct {
	TBS testTBSRequest
}

func testOCSPRequestDER(t *testing.T, nameHash, keyHash []byte) []byte {
	t.Helper()
	request := testOCSPRequest{TBS: testTBSRequest{RequestList: []testSingleRequest{{
		CertID: testCertID{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  x509util.OIDSHA1,
				Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
			},
			IssuerNameHash: nameHash,
			IssuerKeyHash:  keyHash,
			SerialNumber:   big.NewInt(0x0102),
		},
	}}}}
	der, err := asn1.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestQueryWithoutIssuerKeyHash(t *testing.T) {
	runtime, identity, managed := testOCSPCA(t)
	responder := newResponder(runtime, nil)
	nameHash := sha1.Sum(identity.IssuerName())

	request, err := ocsp.ParseRequest(testOCSPRequestDER(t, nameHash[:], []byte{}))
	if err != nil {
		t.Fatal(err)
	}
	result, status := responder.queryStatus(context.Background(), runtime.Store(), request, 0, managed)
	if result != queryOK || status.Status != ocsp.StatusGood {
		t.Errorf("missing key hash: result %v status %v", result, status.Status)
	}

	wrongName := sha1.Sum([]byte("CN=Other CA"))
	request, err = ocsp.ParseRequest(testOCSPRequestDER(t, wrongName[:], []byte{}))
	if err != nil {
		t.Fatal(err)
	}
	result, status = responder.queryStatus(context.Background(), runtime.Store(), request, 0, managed)
	if result != queryOK || status.Status != ocsp.StatusUnknown {
		t.Errorf("wrong name hash: result %v status %v", result, status.Status)
	}

	keyHash := sha1.Sum(identity.IssuerKey())
	request, err = ocsp.ParseRequest(testOCSPRequestDER(t, nameHash[:], keyHash[:]))
	if err != nil {
		t.Fatal(err)
	}
	result, status = responder.queryStatus(context.Background(), runtime.Store(), request, 0, managed)
	if result != queryOK || status.Status != ocsp.StatusGood {
		t.Errorf("matching hashes: result %v status %v", result, status.Status)
	}
}

// A timed-out request is answered with tryLater rather than an HTTP error, so
// a client can distinguish a transient responder failure and retry.
func TestGenerateErrorTryLater(t *testing.T) {
	responder := newResponder(nil, nil)
	der, ok := responder.generateError(wireTryLater)
	if !ok {
		t.Fatal("generateError(wireTryLater) failed")
	}
	want := []byte{0x30, 0x03, 0x0a, 0x01, byte(ocsp.ResponseTryLater)}
	if !bytes.Equal(der, want) {
		t.Fatalf("tryLater response = %x, want %x", der, want)
	}
}
