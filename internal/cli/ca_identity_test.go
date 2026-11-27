/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/store"
)

func testCAIdentityDER(t *testing.T, serial int64) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "Test CA"},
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

// TestCurrentCARecord checks that a CA whose certificate was rolled back to an
// earlier key selects the matching record, not merely the newest id.
func TestCurrentCARecord(t *testing.T) {
	currentDER := testCAIdentityDER(t, 1)
	staleDER := testCAIdentityDER(t, 2)

	currentIdentity, err := ca.ParseIdentity(currentDER, "root")
	if err != nil {
		t.Fatal(err)
	}
	staleIdentity, err := ca.ParseIdentity(staleDER, "root")
	if err != nil {
		t.Fatal(err)
	}
	currentHash := currentIdentity.SPKIHash()
	staleHash := staleIdentity.SPKIHash()
	records := []store.CARecord{
		{ID: 1, Name: "root", KeyHash: currentHash},
		{ID: 2, Name: "root", KeyHash: staleHash},
	}

	record := currentCARecord(records, "root", currentDER)
	if record == nil || record.ID != 1 {
		t.Errorf("current identity record = %+v, want id 1", record)
	}
	record = currentCARecord(records, "root", staleDER)
	if record == nil || record.ID != 2 {
		t.Errorf("stale identity record = %+v, want id 2", record)
	}
	if record := currentCARecord(records, "root", testCAIdentityDER(t, 3)); record != nil {
		t.Errorf("unknown certificate selected %+v", record)
	}
	// An unparsable certificate falls back to the newest record so listing
	// still shows something useful.
	record = currentCARecord(records, "root", []byte{1, 2, 3})
	if record == nil || record.ID != 2 {
		t.Errorf("fallback record = %+v, want id 2", record)
	}
}
