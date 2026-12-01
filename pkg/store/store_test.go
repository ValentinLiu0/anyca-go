/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	database, err := Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

// TestPragmasSurviveReconnect forces the pool to discard its connection and
// checks that the replacement still enforces foreign keys and has the busy
// timeout.  Without the connector these PRAGMAs would only be set on the
// first physical connection.
func TestPragmasSurviveReconnect(t *testing.T) {
	database := openTestStore(t)
	database.db.SetConnMaxLifetime(time.Nanosecond)
	t.Cleanup(func() { database.db.SetConnMaxLifetime(0) })
	time.Sleep(time.Millisecond)

	for _, test := range []struct {
		pragma string
		want   int64
	}{
		{"foreign_keys", 1},
		{"busy_timeout", 5000},
		{"synchronous", 2},
	} {
		var got int64
		if err := database.db.QueryRow("PRAGMA " + test.pragma).Scan(&got); err != nil {
			t.Fatalf("PRAGMA %s: %v", test.pragma, err)
		}
		if got != test.want {
			t.Errorf("PRAGMA %s = %d, want %d", test.pragma, got, test.want)
		}
	}
	if stats := database.db.Stats(); stats.MaxLifetimeClosed == 0 {
		t.Fatal("no connection was replaced; the reconnect path was not exercised")
	}
}

// TestForeignKeyEnforcedAfterReconnect checks the security-relevant effect of
// the connection PRAGMAs: a revoked certificate cannot be deleted from a
// replacement connection either.
func TestForeignKeyEnforcedAfterReconnect(t *testing.T) {
	database := openTestStore(t)
	id, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{0xab}, CAKeyHashSize))
	if err != nil {
		t.Fatalf("RegisterCA: %v", err)
	}
	serial := []byte{1, 2, 3}
	if err := database.AddCertificate(id, Certificate{Serial: serial, NotAfter: 2000000000}); err != nil {
		t.Fatalf("AddCertificate: %v", err)
	}
	if err := database.AddRevocation(id, Revocation{Serial: serial, RevokedAt: time.Now().Unix()}); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}

	database.db.SetConnMaxLifetime(time.Nanosecond)
	t.Cleanup(func() { database.db.SetConnMaxLifetime(0) })
	time.Sleep(time.Millisecond)
	if err := database.DeleteCertificate(id, serial); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteCertificate after reconnect = %v, want ErrConflict", err)
	}
}

func testCAConfig(name string) *CAConfig {
	return &CAConfig{
		Name:                  name,
		HSMProvider:           "provider",
		TokenLabel:            "token",
		PIN:                   "1234",
		KeyLabel:              "key",
		CACert:                []byte{1, 2, 3},
		OCSPSignerTokenLabel:  "token",
		OCSPSignerPIN:         "1234",
		OCSPSignerKeyLabel:    "ocsp-key",
		OCSPSignerCert:        []byte{4, 5, 6},
		OCSPResponderEndpoint: name,
	}
}

func TestRegisterCA(t *testing.T) {
	database := openTestStore(t)
	hash := bytes.Repeat([]byte{0xab}, CAKeyHashSize)
	id, err := database.RegisterCA("root-ca", hash)
	if err != nil {
		t.Fatalf("RegisterCA: %v", err)
	}
	again, err := database.RegisterCA("root-ca", hash)
	if err != nil || again != id {
		t.Fatalf("idempotent RegisterCA = %d, %v", again, err)
	}
	other, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{0xcd}, CAKeyHashSize))
	if err != nil {
		t.Fatalf("new identity: %v", err)
	}
	if other == id {
		t.Fatalf("new key hash reused id %d", id)
	}
	records, err := database.ListCAs()
	if err != nil {
		t.Fatalf("ListCAs: %v", err)
	}
	if len(records) != 2 || records[0].ID != id || records[0].Name != "root-ca" ||
		!bytes.Equal(records[0].KeyHash[:], hash) {
		t.Fatalf("records = %+v", records)
	}
	if _, err := database.RegisterCA("", hash); !errors.Is(err, ErrArgument) {
		t.Errorf("empty name error = %v", err)
	}
	if _, err := database.RegisterCA("name", hash[:10]); !errors.Is(err, ErrArgument) {
		t.Errorf("short hash error = %v", err)
	}
}

func TestCAConfigs(t *testing.T) {
	database := openTestStore(t)
	first := testCAConfig("first")
	if err := database.AddCAConfig(first); err != nil {
		t.Fatalf("AddCAConfig: %v", err)
	}
	if err := database.AddCAConfig(first); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate error = %v", err)
	}
	loaded, err := database.GetCAConfig("first")
	if err != nil {
		t.Fatalf("GetCAConfig: %v", err)
	}
	if loaded.OCSPSignerDigest != DefaultOCSPSignerDigest {
		t.Errorf("digest default = %q", loaded.OCSPSignerDigest)
	}
	loaded.OCSPUpdatePeriodMin = 42
	loaded.CRLPeriodMin = 7
	if err := database.UpdateCAConfig(loaded); err != nil {
		t.Fatalf("UpdateCAConfig: %v", err)
	}
	updated, err := database.GetCAConfig("first")
	if err != nil || updated.OCSPUpdatePeriodMin != 42 || updated.CRLPeriodMin != 7 {
		t.Fatalf("updated = %+v, %v", updated, err)
	}
	missing := testCAConfig("missing")
	missing.OCSPUpdatePeriodMin = 1
	if err := database.UpdateCAConfig(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing update error = %v", err)
	}

	second := testCAConfig("second")
	if err := database.AddCAConfig(second); err != nil {
		t.Fatal(err)
	}
	configs, err := database.ListCAConfigs()
	if err != nil {
		t.Fatalf("ListCAConfigs: %v", err)
	}
	if len(configs) != 2 || configs[0].Name != "first" || configs[1].Name != "second" {
		t.Fatalf("configs = %+v", configs)
	}
	if err := database.DeleteCAConfig("first"); err != nil {
		t.Fatalf("DeleteCAConfig: %v", err)
	}
	if err := database.DeleteCAConfig("first"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete error = %v", err)
	}
	if _, err := database.GetCAConfig("first"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get deleted error = %v", err)
	}
	if err := database.AddCAConfig(&CAConfig{Name: "incomplete"}); !errors.Is(err, ErrArgument) {
		t.Errorf("incomplete config error = %v", err)
	}
}

func TestCertificatesAndRevocations(t *testing.T) {
	database := openTestStore(t)
	caID, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{1}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}
	serial := []byte{0x12, 0x34}
	if err := database.AddCertificate(caID, Certificate{Serial: serial, NotAfter: 1000}); err != nil {
		t.Fatalf("AddCertificate: %v", err)
	}
	if err := database.AddCertificate(caID, Certificate{Serial: serial, NotAfter: 1000}); !errors.Is(err, ErrDuplicate) {
		t.Errorf("duplicate certificate error = %v", err)
	}
	exists, err := database.CertificateExists(caID, serial)
	if err != nil || !exists {
		t.Fatalf("CertificateExists = %v, %v", exists, err)
	}
	certificate, err := database.GetCertificate(caID, serial)
	if err != nil || certificate.NotAfter != 1000 {
		t.Fatalf("GetCertificate = %+v, %v", certificate, err)
	}

	if err := database.AddRevocation(caID, Revocation{Serial: serial, RevokedAt: 500, Reason: 1}); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}
	revocation, err := database.GetRevocation(caID, serial)
	if err != nil || revocation.RevokedAt != 500 || revocation.Reason != 1 {
		t.Fatalf("GetRevocation = %+v, %v", revocation, err)
	}
	if err := database.DeleteCertificate(caID, serial); !errors.Is(err, ErrConflict) {
		t.Errorf("delete revoked certificate error = %v", err)
	}
	revocations, err := database.ListRevocations(caID, 0)
	if err != nil || len(revocations) != 1 {
		t.Fatalf("ListRevocations = %+v, %v", revocations, err)
	}
	revocation.Reason = 4
	if err := database.UpdateRevocation(caID, revocation); err != nil {
		t.Fatalf("UpdateRevocation: %v", err)
	}
	if err := database.DeleteRevocation(caID, serial); err != nil {
		t.Fatalf("DeleteRevocation: %v", err)
	}
	if err := database.DeleteCertificate(caID, serial); err != nil {
		t.Fatalf("delete certificate after revocation: %v", err)
	}

	// A revocation requires a recorded certificate.
	if err := database.AddRevocation(caID, Revocation{Serial: []byte{9}, RevokedAt: 1}); !errors.Is(err, ErrNotFound) {
		t.Errorf("orphan revocation error = %v", err)
	}
	if err := database.AddCertificate(999, Certificate{Serial: serial}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown CA error = %v", err)
	}
	for _, bad := range [][]byte{nil, {}, {0}, {0, 0}, bytes.Repeat([]byte{0xff}, 21)} {
		if err := database.AddCertificate(caID, Certificate{Serial: bad}); !errors.Is(err, ErrArgument) {
			t.Errorf("serial %x error = %v", bad, err)
		}
	}
}

func TestLookupCertificateStatus(t *testing.T) {
	database := openTestStore(t)
	caID, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{2}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}

	recorded := []byte{0x01}
	revoked := []byte{0x02}
	for _, serial := range [][]byte{recorded, revoked} {
		if err := database.AddCertificate(caID, Certificate{Serial: serial}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.AddRevocation(caID, Revocation{Serial: revoked, RevokedAt: 500, Reason: 4}); err != nil {
		t.Fatal(err)
	}

	status, err := database.LookupCertificateStatus(caID, []byte{0x03})
	if err != nil || status.Recorded || status.Revocation != nil {
		t.Errorf("unknown status = %+v, %v", status, err)
	}
	status, err = database.LookupCertificateStatus(caID, recorded)
	if err != nil || !status.Recorded || status.Revocation != nil {
		t.Errorf("good status = %+v, %v", status, err)
	}
	status, err = database.LookupCertificateStatus(caID, revoked)
	if err != nil || !status.Recorded || status.Revocation == nil ||
		status.Revocation.RevokedAt != 500 || status.Revocation.Reason != 4 {
		t.Errorf("revoked status = %+v, %v", status, err)
	}
	if _, err := database.LookupCertificateStatus(999, recorded); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown CA error = %v", err)
	}
}

func TestLookupCertificateStatusContext(t *testing.T) {
	database := openTestStore(t)
	if database.read == nil {
		t.Fatal("store has no read pool")
	}
	caID, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{3}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}
	serial := []byte{0x2a}
	if err := database.AddCertificate(caID, Certificate{Serial: serial}); err != nil {
		t.Fatal(err)
	}
	status, err := database.LookupCertificateStatusContext(context.Background(), caID, serial)
	if err != nil || !status.Recorded || status.Revocation != nil {
		t.Fatalf("lookup = %+v, %v", status, err)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := database.LookupCertificateStatusContext(cancelled, caID, serial); err == nil {
		t.Fatal("lookup with a cancelled context succeeded")
	}

	// Several readers share the pool without blocking each other.
	var wait sync.WaitGroup
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			status, err := database.LookupCertificateStatus(caID, serial)
			if err != nil || !status.Recorded {
				t.Errorf("concurrent lookup = %+v, %v", status, err)
			}
		}()
	}
	wait.Wait()
}

func TestCRLNumberAndDataVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	caID, err := first.RegisterCA("root-ca", bytes.Repeat([]byte{1}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}
	number1, err := first.ReserveCRLNumber(caID)
	if err != nil {
		t.Fatalf("ReserveCRLNumber: %v", err)
	}
	number2, err := first.ReserveCRLNumber(caID)
	if err != nil || number2 != number1+1 {
		t.Fatalf("second ReserveCRLNumber = %d, %v (first %d)", number2, err, number1)
	}

	if err := first.AddCAConfig(testCAConfig("root-ca")); err != nil {
		t.Fatal(err)
	}
	if err := first.SetCRLNumber("root-ca", 9); err != nil {
		t.Fatalf("SetCRLNumber: %v", err)
	}
	loaded, err := second.GetCAConfig("root-ca")
	if err != nil || loaded.CRLNumber != 9 {
		t.Fatalf("stored config = %+v, %v", loaded, err)
	}
	if err := first.SetCRLNumber("missing", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing SetCRLNumber error = %v", err)
	}

	before, err := first.DataVersion()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.ReserveCRLNumber(caID); err != nil {
		t.Fatal(err)
	}
	after, err := first.DataVersion()
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Errorf("data version did not change (%d)", before)
	}
	if _, err := first.ReserveCRLNumber(999); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown CA reserve error = %v", err)
	}
}

func TestDataVersionSeesWritesThroughSameStore(t *testing.T) {
	database := openTestStore(t)
	before, err := database.DataVersion()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{1}, CAKeyHashSize)); err != nil {
		t.Fatal(err)
	}
	after, err := database.DataVersion()
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Errorf("data version did not change after a write through the same Store (%d)", before)
	}
}

// TestOpenPreservesExistingPermissions checks that opening an existing store
// does not change its mode.  A shared deployment may grant a service group
// access to the database, and running the CLI as root or another user must
// leave that setup alone.
func TestOpenPreservesExistingPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	path := filepath.Join(t.TempDir(), "store.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o660 {
		t.Errorf("store permissions = %o, want the existing 660", got)
	}
}

// TestOpenRejectsDSNSyntax checks that a path is either used literally by
// both the pre-open and SQLite, or rejected.  Accepting '?', a "file:" URI or
// ":memory:" would make the two open different databases.
func TestOpenRejectsDSNSyntax(t *testing.T) {
	directory := t.TempDir()
	cases := []struct {
		name string
		path string
	}{
		{"query", filepath.Join(directory, "store?prod.db")},
		{"file URI", "file:" + filepath.Join(directory, "store.db")},
		{"memory", ":memory:"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Open(test.path); !errors.Is(err, ErrArgument) {
				t.Fatalf("Open(%q) error = %v, want ErrArgument", test.path, err)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(directory, "store?prod.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("rejected path created a file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "store.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("rejected file URI created a file: %v", err)
	}
}

// TestOpenErrorNamesFailingStep checks that an open failure reports the store
// path, the step that failed and the underlying cause, and that the cause
// stays inspectable with errors.As.
func TestOpenErrorNamesFailingStep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "store.db")
	_, err := Open(path)
	var openErr *OpenError
	if !errors.As(err, &openErr) {
		t.Fatalf("error = %v, want *OpenError", err)
	}
	if openErr.Path != path {
		t.Errorf("path = %q, want %q", openErr.Path, path)
	}
	if openErr.Stage != "open the database file" {
		t.Errorf("stage = %q", openErr.Stage)
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		t.Errorf("cause does not wrap *os.PathError: %v", err)
	}
	message := err.Error()
	if !strings.Contains(message, "cannot open store") ||
		!strings.Contains(message, path) ||
		!strings.Contains(message, "open the database file") {
		t.Errorf("error = %q", message)
	}
}

func TestOpenErrorNonDatabaseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	if err := os.WriteFile(path, []byte("this is not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(path)
	var openErr *OpenError
	if !errors.As(err, &openErr) {
		t.Fatalf("error = %v, want *OpenError", err)
	}
	if openErr.Path != path || openErr.Stage == "" || openErr.Err == nil {
		t.Errorf("OpenError = %+v", openErr)
	}
	if !strings.Contains(err.Error(), "cannot open store") {
		t.Errorf("error = %q", err)
	}
}

func TestOpenErrorUnsupportedSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec("PRAGMA user_version = 2"); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = Open(path)
	var openErr *OpenError
	if !errors.As(err, &openErr) {
		t.Fatalf("error = %v, want *OpenError", err)
	}
	if openErr.Stage != "prepare the database schema" {
		t.Errorf("stage = %q", openErr.Stage)
	}
	if !strings.Contains(err.Error(), "unsupported store schema version 2 (expected 1)") {
		t.Errorf("error = %q", err)
	}
}

func TestRevocationValidation(t *testing.T) {
	database := openTestStore(t)
	caID, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{1}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}
	for index, reason := range []int{-1, 7, 8, 11} {
		serial := []byte{byte(index + 1)}
		if err := database.AddCertificate(caID, Certificate{Serial: serial, NotAfter: 1000}); err != nil {
			t.Fatal(err)
		}
		err := database.AddRevocation(caID, Revocation{Serial: serial, RevokedAt: 1, Reason: reason})
		if !errors.Is(err, ErrArgument) {
			t.Errorf("reason %d error = %v, want ErrArgument", reason, err)
		}
		if err := database.UpdateRevocation(caID, Revocation{Serial: serial, RevokedAt: 1, Reason: reason}); !errors.Is(err, ErrArgument) {
			t.Errorf("update reason %d error = %v, want ErrArgument", reason, err)
		}
	}
	if err := database.AddRevocation(caID, Revocation{Serial: []byte{1}, RevokedAt: 1, Reason: 6}); err != nil {
		t.Errorf("valid reason 6: %v", err)
	}
}

func TestCertificateNotAfterValidation(t *testing.T) {
	database := openTestStore(t)
	caID, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{1}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}
	for _, notAfter := range []int64{-1, maxASN1Epoch + 1} {
		err := database.AddCertificate(caID, Certificate{Serial: []byte{1}, NotAfter: notAfter})
		if !errors.Is(err, ErrArgument) {
			t.Errorf("AddCertificate notAfter %d error = %v, want ErrArgument", notAfter, err)
		}
	}
	if err := database.AddCertificate(caID, Certificate{Serial: []byte{1}, NotAfter: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateCertificate(caID, Certificate{Serial: []byte{1}, NotAfter: -1}); !errors.Is(err, ErrArgument) {
		t.Errorf("UpdateCertificate negative notAfter error = %v, want ErrArgument", err)
	}
}

func TestReserveCRLNumberUsesConfigValue(t *testing.T) {
	database := openTestStore(t)
	caID, err := database.RegisterCA("root-ca", bytes.Repeat([]byte{1}, CAKeyHashSize))
	if err != nil {
		t.Fatal(err)
	}
	configuration := testCAConfig("root-ca")
	configuration.CRLNumber = 5_000_000_000
	if err := database.AddCAConfig(configuration); err != nil {
		t.Fatal(err)
	}
	number, err := database.ReserveCRLNumber(caID)
	if err != nil {
		t.Fatal(err)
	}
	if number != configuration.CRLNumber {
		t.Errorf("ReserveCRLNumber = %d, want at least %d", number, configuration.CRLNumber)
	}
	next, err := database.ReserveCRLNumber(caID)
	if err != nil || next != number+1 {
		t.Errorf("second ReserveCRLNumber = %d, %v (want %d)", next, err, number+1)
	}
}
