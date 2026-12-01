/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package store implements the AnyCA SQLite store.
//
// Each CA identity (name, key hash) owns a certificate table and a revocation
// table.  A name registered with a new key hash gets a new identity and new
// tables; the old records remain with the old identity.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// SchemaVersion is the only database schema this implementation accepts.
const SchemaVersion = 1

// CAKeyHashSize is the size of a CA SubjectPublicKeyInfo SHA-256 hash.
const CAKeyHashSize = 32

// DefaultOCSPSignerDigest is returned when no digest is stored.
const DefaultOCSPSignerDigest = "sha384"

const (
	maxASN1Epoch = int64(253402300799)
)

// Store errors.  Use errors.Is to classify a failure.
var (
	ErrArgument  = errors.New("store: invalid argument")
	ErrNotFound  = errors.New("store: not found")
	ErrDuplicate = errors.New("store: duplicate")
	ErrConflict  = errors.New("store: conflict")
	ErrDatabase  = errors.New("store: database error")
)

// Store is an open AnyCA database.  It is safe for concurrent use through
// database/sql, but the C implementation serializes higher-level sessions;
// callers that need that behavior hold their own lock.
type Store struct {
	db   *sql.DB
	read *sql.DB
	// version is a dedicated single connection used for PRAGMA data_version.
	// SQLite reports changes made by other connections, but not by the
	// connection that executes the PRAGMA.  Keeping the probe off the writer
	// pool makes writes performed through Store (including through Core.Store)
	// visible to Core's refresh logic even in the same process.
	version *sql.DB
	path    string

	closeMu sync.Mutex
	closed  bool
}

// CAConfig is one stored CA configuration.
type CAConfig struct {
	Name                  string
	HSMProvider           string
	TokenLabel            string
	PIN                   string
	KeyLabel              string
	CACert                []byte
	OCSPSignerHSMProvider string
	OCSPSignerTokenLabel  string
	OCSPSignerPIN         string
	OCSPSignerKeyLabel    string
	OCSPSignerCert        []byte
	OCSPSignerDigest      string
	CRLPeriodMin          uint32
	OCSPUpdatePeriodMin   uint32
	CRLNumber             uint64
	OCSPResponderEndpoint string
}

// CARecord is one registered CA identity.
type CARecord struct {
	ID      int64
	Name    string
	KeyHash [CAKeyHashSize]byte
}

// Certificate is one issued-certificate record.
type Certificate struct {
	Serial   []byte
	NotAfter int64
}

// Revocation is one revoked-certificate record.
type Revocation struct {
	Serial    []byte
	RevokedAt int64
	Reason    int
}

// OpenError reports that the store database could not be opened or brought to
// a usable schema.  Stage names the initialization step that failed and Err
// is the underlying cause.
type OpenError struct {
	Path  string
	Stage string
	Err   error
}

func (e *OpenError) Error() string {
	if e.Stage == "" {
		return fmt.Sprintf("cannot open store %q: %v", e.Path, e.Err)
	}
	return fmt.Sprintf("cannot open store %q: %s: %v", e.Path, e.Stage, e.Err)
}

// Unwrap returns the underlying cause so callers can inspect it with
// errors.Is and errors.As.
func (e *OpenError) Unwrap() error { return e.Err }

func openFailure(path, stage string, err error) error {
	return &OpenError{Path: path, Stage: stage, Err: err}
}

// Open opens or creates the database at path.  Every failure after the path
// check is returned as an *OpenError that names the failed step and carries
// the underlying cause.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: store path is not set", ErrArgument)
	}
	// modernc.org/sqlite treats the string as a DSN: a non-"file:" path is
	// truncated at the first '?', "file:" selects SQLite's URI syntax, and
	// ":memory:" is not a persistent store.  The pre-open below would act on
	// the literal path while SQLite opens a different database, so only plain
	// filesystem paths are accepted.
	if strings.ContainsRune(path, '?') || path == ":memory:" ||
		(len(path) >= len("file:") && strings.EqualFold(path[:len("file:")], "file:")) {
		return nil, fmt.Errorf("%w: store path %q must be a plain filesystem path, not a SQLite DSN", ErrArgument, path)
	}
	// OpenFile applies mode 0600 only when it creates the database.  An
	// existing store is deliberately left untouched: an operator may have
	// given a service group access, and running the CLI or server as root or
	// as another user must not change (or fail on) those permissions.
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, openFailure(path, "open the database file", err)
	}
	if err := file.Close(); err != nil {
		return nil, openFailure(path, "close the database file", err)
	}

	connector, err := sqlite.NewConnector(path)
	if err != nil {
		return nil, openFailure(path, "initialize the SQLite driver", err)
	}
	pragmas := []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA foreign_keys = ON",
		"PRAGMA synchronous = FULL",
	}
	// The PRAGMAs are connection-scoped.  Applying them through the connector
	// makes them run again whenever database/sql opens a replacement
	// connection, so foreign-key enforcement and the busy timeout cannot be
	// lost silently after a reconnect.
	db := sql.OpenDB(pragmaConnector{Connector: connector, pragmas: pragmas})
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()

	ctx := context.Background()
	// Startup may race another process for the write lock.  Keep the waits
	// short so a stuck lock fails in seconds instead of accumulating the
	// regular 5-second busy timeout on every retry.
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 500"); err != nil {
		return nil, openFailure(path, "configure the startup lock timeout", err)
	}
	var mode string
	if err := retryLocked(func() error {
		return db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode)
	}); err != nil {
		return nil, openFailure(path, "enable write-ahead logging (WAL)", err)
	}
	// WAL is requested but not required: SQLite may keep another journal mode
	// on filesystems that cannot provide it (some network mounts).  The read
	// pool then sees more contention, but refusing to start would make an
	// existing store unusable.
	if err := prepareSchema(ctx, db); err != nil {
		return nil, openFailure(path, "prepare the database schema", err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
		return nil, openFailure(path, "restore the busy timeout", err)
	}

	// Lookups run on their own small pool so a slow OCSP query cannot occupy
	// the single writer connection that serializes configuration loads and
	// CRL number reservations.  WAL makes readers independent of the writer.
	read := sql.OpenDB(pragmaConnector{Connector: connector, pragmas: pragmas})
	read.SetMaxOpenConns(4)
	read.SetMaxIdleConns(4)
	read.SetConnMaxLifetime(0)

	// A separate one-connection pool gives PRAGMA data_version a stable
	// baseline that is distinct from the writer connection.  Using a shared
	// read-pool connection would be incorrect because data_version is scoped
	// to one SQLite connection and its value is meaningless on another.
	version := sql.OpenDB(pragmaConnector{Connector: connector, pragmas: pragmas})
	version.SetMaxOpenConns(1)
	version.SetMaxIdleConns(1)
	version.SetConnMaxLifetime(0)

	s := &Store{db: db, read: read, version: version, path: path}
	ok = true
	return s, nil
}

// Close closes the database.  It is safe to call more than once; the handles
// are never replaced, so concurrent users only observe database/sql's normal
// "database is closed" errors.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var versionErr, readErr error
	if s.version != nil {
		versionErr = s.version.Close()
	}
	if s.read != nil {
		readErr = s.read.Close()
	}
	writeErr := s.db.Close()
	return errors.Join(versionErr, readErr, writeErr)
}

// Path returns the database path.
func (s *Store) Path() string { return s.path }

func databaseError(op string, err error) error {
	return fmt.Errorf("%w: %s: %v", ErrDatabase, op, err)
}

// sqliteCode returns the SQLite result code carried by err.  modernc.org/sqlite
// reports both primary and extended codes, which lets the store classify
// failures without depending on driver message text.
func sqliteCode(err error) (int, bool) {
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) {
		return sqliteErr.Code(), true
	}
	return 0, false
}

func isBusy(err error) bool {
	if err == nil {
		return false
	}
	if code, ok := sqliteCode(err); ok {
		switch code & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return true
		}
		return false
	}
	// Fallback for an error that does not expose a SQLite result code (for
	// example one wrapped by a future driver layer).
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "locked") || strings.Contains(text, "busy")
}

const (
	// openRetryTimeout bounds startup lock retries.  Each attempt waits at
	// most the short busy timeout configured by Open, so a lock held by a
	// stuck process fails startup in about this long instead of minutes.
	openRetryTimeout = 20 * time.Second
	openRetryDelay   = 100 * time.Millisecond
)

func retryLocked(fn func() error) error {
	deadline := time.Now().Add(openRetryTimeout)
	var err error
	for {
		err = fn()
		if err == nil {
			return nil
		}
		if !isBusy(err) {
			return err
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(openRetryDelay)
	}
}

func prepareSchema(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("cannot read the schema version: %w", err)
	}
	var count int
	if err := db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'ca_config'").Scan(&count); err != nil {
		return fmt.Errorf("cannot inspect the schema: %w", err)
	}
	if count == 0 {
		var caCount int
		if err := db.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'ca'").Scan(&caCount); err != nil {
			return fmt.Errorf("cannot inspect the schema: %w", err)
		}
		if caCount != 0 || version != 0 {
			return errors.New("unsupported store schema; create a new database")
		}
		if err := retryLocked(func() error {
			return createSchema(ctx, db)
		}); err != nil {
			return fmt.Errorf("cannot create the schema: %w", err)
		}
		return nil
	}
	if version != SchemaVersion {
		return fmt.Errorf("unsupported store schema version %d (expected %d); create a new database",
			version, SchemaVersion)
	}
	return nil
}

func createSchema(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	statements := []string{
		`CREATE TABLE IF NOT EXISTS ca (
			id       INTEGER PRIMARY KEY,
			name     TEXT NOT NULL,
			key_hash BLOB NOT NULL,
			UNIQUE (name, key_hash)
		)`,
		`CREATE TABLE IF NOT EXISTS crl_state (
			ca_id       INTEGER PRIMARY KEY REFERENCES ca (id),
			next_number INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ca_config (
			name                     TEXT PRIMARY KEY,
			hsm_provider             TEXT NOT NULL,
			token_label              TEXT NOT NULL,
			pin                      TEXT NOT NULL,
			key_label                TEXT NOT NULL,
			ca_cert                  BLOB NOT NULL,
			ocsp_signer_token_label  TEXT NOT NULL,
			ocsp_signer_pin          TEXT NOT NULL,
			ocsp_signer_key_label    TEXT NOT NULL,
			ocsp_signer_cert         BLOB NOT NULL,
			crl_publish_period_min   INTEGER NOT NULL DEFAULT 0,
			ocsp_update_period_min   INTEGER NOT NULL DEFAULT 0,
			ocsp_responder_endpoint  TEXT NOT NULL UNIQUE,
			ocsp_signer_digest       TEXT NOT NULL DEFAULT 'sha384',
			crl_number               INTEGER NOT NULL DEFAULT 0,
			ocsp_signer_hsm_provider TEXT NOT NULL DEFAULT ''
		)`,
		`PRAGMA user_version = 1`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: CA name is not set", ErrArgument)
	}
	return nil
}

func validateCAID(id int64) error {
	if id <= 0 {
		return fmt.Errorf("%w: CA id is not valid", ErrArgument)
	}
	return nil
}

func validateSerial(serial []byte) error {
	if err := x509util.ValidateSerial(serial); err != nil {
		return fmt.Errorf("%w: %v", ErrArgument, err)
	}
	return nil
}

func validateRevokedAt(revokedAt int64) error {
	if revokedAt <= 0 || revokedAt > maxASN1Epoch {
		return fmt.Errorf("%w: revocation time is outside the ASN.1 time range", ErrArgument)
	}
	return nil
}

func validateCAConfig(c *CAConfig) error {
	if c == nil {
		return fmt.Errorf("%w: CA configuration is not set", ErrArgument)
	}
	required := []string{
		c.Name, c.HSMProvider, c.TokenLabel, c.PIN, c.KeyLabel,
		c.OCSPSignerTokenLabel, c.OCSPSignerPIN, c.OCSPSignerKeyLabel,
		c.OCSPResponderEndpoint,
	}
	for _, value := range required {
		if value == "" {
			return fmt.Errorf("%w: CA configuration has an empty required field", ErrArgument)
		}
	}
	if len(c.CACert) == 0 || len(c.OCSPSignerCert) == 0 {
		return fmt.Errorf("%w: CA configuration certificate is missing", ErrArgument)
	}
	if c.CRLNumber > math.MaxInt64 {
		return fmt.Errorf("%w: CA configuration CRL number is out of range", ErrArgument)
	}
	return nil
}

// rowQuerier is the subset of *sql.DB used by read-only validation, so the
// same checks can run on the writer or the read pool.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func caExistsOn(ctx context.Context, db rowQuerier, id int64) error {
	var one int
	err := db.QueryRowContext(ctx, "SELECT 1 FROM ca WHERE id = ?1", id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: CA id %d is not registered", ErrNotFound, id)
	}
	if err != nil {
		return databaseError("CA lookup", err)
	}
	return nil
}

func (s *Store) caExists(ctx context.Context, id int64) error {
	return caExistsOn(ctx, s.db, id)
}

// validateCA checks a CA identity and that it is registered.
// validateCAOn checks a CA identity and that it is registered, against a
// specific connection pool so read-only operations can use the reader pool.
func validateCAOn(ctx context.Context, db rowQuerier, id int64) error {
	if err := validateCAID(id); err != nil {
		return err
	}
	return caExistsOn(ctx, db, id)
}

// validateCAAndSerialOn checks a CA identity and a certificate serial against
// db before a table access.
func validateCAAndSerialOn(ctx context.Context, db rowQuerier, id int64, serial []byte) error {
	if err := validateCAID(id); err != nil {
		return err
	}
	if err := validateSerial(serial); err != nil {
		return err
	}
	return caExistsOn(ctx, db, id)
}

// validateCAAndSerial checks a CA identity and a certificate serial before a
// table access.
func (s *Store) validateCAAndSerial(ctx context.Context, id int64, serial []byte) error {
	return validateCAAndSerialOn(ctx, s.db, id, serial)
}

// validateCARevocation checks a CA identity and a revocation record before a
// table access.
func (s *Store) validateCARevocation(ctx context.Context, id int64, revocation Revocation) error {
	if err := validateCAID(id); err != nil {
		return err
	}
	if err := validateSerial(revocation.Serial); err != nil {
		return err
	}
	if err := validateRevokedAt(revocation.RevokedAt); err != nil {
		return err
	}
	if err := validateRevocationReason(revocation.Reason); err != nil {
		return err
	}
	return s.caExists(ctx, id)
}

func validateRevocationReason(reason int) error {
	// RFC 5280 reasonCode values 0..10.  Value 7 is unused, and
	// removeFromCRL (8) only has meaning in a delta CRL; this implementation
	// publishes full CRLs only.
	if reason < 0 || reason > 10 || reason == 7 || reason == 8 {
		return fmt.Errorf("%w: invalid revocation reason %d", ErrArgument, reason)
	}
	return nil
}

func validateNotAfter(notAfter int64) error {
	if notAfter < 0 || notAfter > maxASN1Epoch {
		return fmt.Errorf("%w: certificate expiration is outside the ASN.1 time range", ErrArgument)
	}
	return nil
}

func (s *Store) caTables(ctx context.Context, id int64) error {
	suffix := strconv.FormatInt(id, 10)
	statements := []string{
		`CREATE TABLE IF NOT EXISTS certificate_` + suffix + ` (
			serial    BLOB PRIMARY KEY,
			not_after INTEGER
		) WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS revocation_` + suffix + ` (
			serial     BLOB PRIMARY KEY,
			revoked_at INTEGER NOT NULL,
			reason     INTEGER,
			FOREIGN KEY (serial) REFERENCES certificate_` + suffix + ` (serial)
		) WITHOUT ROWID`,
		// The list commands sort by these columns; the primary key only helps
		// serial lookups.  The indexes are also created for existing stores,
		// where CREATE TABLE IF NOT EXISTS is a no-op.
		`CREATE INDEX IF NOT EXISTS certificate_` + suffix + `_not_after
			ON certificate_` + suffix + ` (not_after)`,
		`CREATE INDEX IF NOT EXISTS revocation_` + suffix + `_revoked_at
			ON revocation_` + suffix + ` (revoked_at)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return databaseError("create CA tables", err)
		}
	}
	return nil
}

// RegisterCA registers (name, keyHash) and returns its id.  Registering the
// same pair is idempotent; a new hash creates a new identity.
func (s *Store) RegisterCA(name string, keyHash []byte) (int64, error) {
	ctx := context.Background()
	if err := validateName(name); err != nil {
		return 0, err
	}
	if len(keyHash) != CAKeyHashSize {
		return 0, fmt.Errorf("%w: CA key hash must be %d bytes", ErrArgument, CAKeyHashSize)
	}

	var id int64
	err := s.db.QueryRowContext(ctx,
		"SELECT id FROM ca WHERE name = ?1 AND key_hash = ?2", name, keyHash).Scan(&id)
	if err == nil {
		if err := s.caTables(ctx, id); err != nil {
			return 0, err
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, databaseError("CA lookup", err)
	}

	if _, err := s.db.ExecContext(ctx,
		"INSERT OR IGNORE INTO ca (name, key_hash) VALUES (?1, ?2)", name, keyHash); err != nil {
		return 0, databaseError("CA insert", err)
	}
	if err := s.db.QueryRowContext(ctx,
		"SELECT id FROM ca WHERE name = ?1 AND key_hash = ?2", name, keyHash).Scan(&id); err != nil {
		return 0, databaseError("CA lookup after insert", err)
	}
	if err := s.caTables(ctx, id); err != nil {
		return 0, err
	}
	return id, nil
}

// ListCAs returns registered CA identities ordered by id.
func (s *Store) ListCAs() ([]CARecord, error) {
	rows, err := s.read.Query("SELECT id, name, key_hash FROM ca ORDER BY id")
	if err != nil {
		return nil, databaseError("CA list", err)
	}
	defer rows.Close()
	var records []CARecord
	for rows.Next() {
		var record CARecord
		var hash []byte
		if err := rows.Scan(&record.ID, &record.Name, &hash); err != nil {
			return nil, databaseError("CA list", err)
		}
		if len(hash) != CAKeyHashSize {
			return nil, fmt.Errorf("%w: stored CA key hash has an invalid size", ErrDatabase)
		}
		copy(record.KeyHash[:], hash)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError("CA list", err)
	}
	return records, nil
}

const caConfigColumns = `name, hsm_provider, token_label, pin, key_label, ca_cert,
	ocsp_signer_token_label, ocsp_signer_pin, ocsp_signer_key_label,
	ocsp_signer_cert, crl_publish_period_min, ocsp_update_period_min,
	ocsp_responder_endpoint, ocsp_signer_digest, crl_number,
	ocsp_signer_hsm_provider`

func scanCAConfig(scanner interface{ Scan(...any) error }) (*CAConfig, error) {
	var c CAConfig
	var digest, provider sql.NullString
	if err := scanner.Scan(
		&c.Name, &c.HSMProvider, &c.TokenLabel, &c.PIN, &c.KeyLabel, &c.CACert,
		&c.OCSPSignerTokenLabel, &c.OCSPSignerPIN, &c.OCSPSignerKeyLabel,
		&c.OCSPSignerCert, &c.CRLPeriodMin, &c.OCSPUpdatePeriodMin,
		&c.OCSPResponderEndpoint, &digest, &c.CRLNumber, &provider,
	); err != nil {
		return nil, err
	}
	if digest.Valid && digest.String != "" {
		c.OCSPSignerDigest = digest.String
	} else {
		c.OCSPSignerDigest = DefaultOCSPSignerDigest
	}
	if provider.Valid {
		c.OCSPSignerHSMProvider = provider.String
	}
	return &c, nil
}

// AddCAConfig inserts a CA configuration.
func (s *Store) AddCAConfig(config *CAConfig) error {
	if err := validateCAConfig(config); err != nil {
		return err
	}
	digest := config.OCSPSignerDigest
	if digest == "" {
		digest = DefaultOCSPSignerDigest
	}
	_, err := s.db.Exec(`INSERT INTO ca_config (
		name, hsm_provider, token_label, pin, key_label, ca_cert,
		ocsp_signer_token_label, ocsp_signer_pin, ocsp_signer_key_label,
		ocsp_signer_cert, crl_publish_period_min, ocsp_update_period_min,
		ocsp_responder_endpoint, ocsp_signer_digest, ocsp_signer_hsm_provider, crl_number)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)`,
		config.Name, config.HSMProvider, config.TokenLabel, config.PIN, config.KeyLabel,
		config.CACert, config.OCSPSignerTokenLabel, config.OCSPSignerPIN,
		config.OCSPSignerKeyLabel, config.OCSPSignerCert, config.CRLPeriodMin,
		config.OCSPUpdatePeriodMin, config.OCSPResponderEndpoint, digest,
		config.OCSPSignerHSMProvider, int64(config.CRLNumber))
	if err != nil {
		return classifyConstraint(err, "CA configuration insert")
	}
	return nil
}

// UpdateCAConfig replaces every field except name and crl_number.
func (s *Store) UpdateCAConfig(config *CAConfig) error {
	if err := validateCAConfig(config); err != nil {
		return err
	}
	digest := config.OCSPSignerDigest
	if digest == "" {
		digest = DefaultOCSPSignerDigest
	}
	result, err := s.db.Exec(`UPDATE ca_config SET
		hsm_provider = ?2, token_label = ?3, pin = ?4, key_label = ?5,
		ca_cert = ?6, ocsp_signer_token_label = ?7, ocsp_signer_pin = ?8,
		ocsp_signer_key_label = ?9, ocsp_signer_cert = ?10,
		crl_publish_period_min = ?11, ocsp_update_period_min = ?12,
		ocsp_responder_endpoint = ?13, ocsp_signer_digest = ?14,
		ocsp_signer_hsm_provider = ?15
		WHERE name = ?1`,
		config.Name, config.HSMProvider, config.TokenLabel, config.PIN, config.KeyLabel,
		config.CACert, config.OCSPSignerTokenLabel, config.OCSPSignerPIN,
		config.OCSPSignerKeyLabel, config.OCSPSignerCert, config.CRLPeriodMin,
		config.OCSPUpdatePeriodMin, config.OCSPResponderEndpoint, digest,
		config.OCSPSignerHSMProvider)
	if err != nil {
		return classifyConstraint(err, "CA configuration update")
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("CA configuration update", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: CA configuration %q", ErrNotFound, config.Name)
	}
	return nil
}

func classifyConstraint(err error, op string) error {
	if code, ok := sqliteCode(err); ok {
		if code&0xff == sqlite3.SQLITE_CONSTRAINT {
			switch code {
			case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
				return fmt.Errorf("%w: %s: %v", ErrDuplicate, op, err)
			default:
				return fmt.Errorf("%w: %s: %v", ErrConflict, op, err)
			}
		}
		return databaseError(op, err)
	}
	// Fallback for an error that does not expose a SQLite result code.
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "unique constraint") {
		return fmt.Errorf("%w: %s: %v", ErrDuplicate, op, err)
	}
	if strings.Contains(text, "constraint failed") {
		return fmt.Errorf("%w: %s: %v", ErrConflict, op, err)
	}
	return databaseError(op, err)
}

// isConstraintViolation reports whether err is a SQLite constraint failure.
func isConstraintViolation(err error) bool {
	if code, ok := sqliteCode(err); ok {
		return code&0xff == sqlite3.SQLITE_CONSTRAINT
	}
	return strings.Contains(strings.ToLower(err.Error()), "constraint failed")
}

// GetCAConfig looks up a CA configuration by name.
func (s *Store) GetCAConfig(name string) (*CAConfig, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	row := s.read.QueryRow("SELECT "+caConfigColumns+" FROM ca_config WHERE name = ?1", name)
	config, err := scanCAConfig(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: CA configuration %q", ErrNotFound, name)
	}
	if err != nil {
		return nil, databaseError("CA configuration lookup", err)
	}
	return config, nil
}

// ListCAConfigs returns CA configurations ordered by name.
func (s *Store) ListCAConfigs() ([]CAConfig, error) {
	rows, err := s.read.Query("SELECT " + caConfigColumns + " FROM ca_config ORDER BY name")
	if err != nil {
		return nil, databaseError("CA configuration list", err)
	}
	defer rows.Close()
	var configs []CAConfig
	for rows.Next() {
		config, err := scanCAConfig(rows)
		if err != nil {
			return nil, databaseError("CA configuration list", err)
		}
		configs = append(configs, *config)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError("CA configuration list", err)
	}
	return configs, nil
}

// DeleteCAConfig deletes a CA configuration.
func (s *Store) DeleteCAConfig(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	result, err := s.db.Exec("DELETE FROM ca_config WHERE name = ?1", name)
	if err != nil {
		return databaseError("CA configuration delete", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("CA configuration delete", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: CA configuration %q", ErrNotFound, name)
	}
	return nil
}

// SetCRLNumber records the most recently published CRL number.
func (s *Store) SetCRLNumber(name string, number uint64) error {
	if err := validateName(name); err != nil {
		return err
	}
	if number > math.MaxInt64 {
		return fmt.Errorf("%w: CRL number is out of range", ErrArgument)
	}
	result, err := s.db.Exec("UPDATE ca_config SET crl_number = ?2 WHERE name = ?1", name, int64(number))
	if err != nil {
		return databaseError("CA CRL number update", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("CA CRL number update", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: CA configuration %q", ErrNotFound, name)
	}
	return nil
}

// ReserveCRLNumber reserves the next CRL number for a registered CA.
func (s *Store) ReserveCRLNumber(id int64) (uint64, error) {
	if err := validateCAID(id); err != nil {
		return 0, err
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, databaseError("CRL number reservation", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return 0, databaseError("CRL number reservation", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
			// database/sql returns the driver connection to the pool without
			// rolling back a raw-SQL transaction.  Discard it so a later
			// writer cannot execute inside the aborted transaction.
			discardConnection(conn)
		}
	}()

	var next int64
	err = conn.QueryRowContext(ctx,
		"SELECT next_number FROM crl_state WHERE ca_id = ?1", id).Scan(&next)
	found := true
	if errors.Is(err, sql.ErrNoRows) {
		found = false
	} else if err != nil {
		return 0, databaseError("CRL number reservation", err)
	}
	if !found {
		var one int
		err = conn.QueryRowContext(ctx, "SELECT 1 FROM ca WHERE id = ?1", id).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("%w: CA id %d is not registered", ErrNotFound, id)
		}
		if err != nil {
			return 0, databaseError("CRL number reservation", err)
		}
		next = 0
	}
	if next < 0 {
		return 0, fmt.Errorf("%w: stored CRL number is invalid", ErrDatabase)
	}
	now := time.Now().Unix()
	if now < 0 {
		now = 0
	}
	reserved := uint64(next)
	if uint64(now) > reserved {
		reserved = uint64(now)
	}
	// ca_config.crl_number is the value exposed to the C implementation.
	// Keep it in the maximum as well so importing or migrating a database
	// that only has the configuration value cannot move the CRL number
	// backwards.
	var configured sql.NullInt64
	err = conn.QueryRowContext(ctx,
		"SELECT c.crl_number FROM ca_config c JOIN ca a ON a.name = c.name WHERE a.id = ?1",
		id).Scan(&configured)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, databaseError("CRL number reservation", err)
	}
	if configured.Valid {
		if configured.Int64 < 0 {
			return 0, fmt.Errorf("%w: configured CRL number is invalid", ErrDatabase)
		}
		if uint64(configured.Int64) > reserved {
			reserved = uint64(configured.Int64)
		}
	}
	if reserved >= math.MaxInt64 {
		return 0, fmt.Errorf("%w: CRL number space is exhausted", ErrDatabase)
	}
	if _, err := conn.ExecContext(ctx,
		"INSERT OR REPLACE INTO crl_state (ca_id, next_number) VALUES (?1, ?2)",
		id, int64(reserved+1)); err != nil {
		return 0, databaseError("CRL number reservation", err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return 0, databaseError("CRL number reservation", err)
	}
	committed = true
	return reserved, nil
}

// discardConnection closes the underlying driver connection so database/sql
// removes it from the pool instead of reusing it.  It is used when a
// transaction cannot be rolled back and its state is unknown.
func discardConnection(conn *sql.Conn) {
	_ = conn.Raw(func(driverConn any) error {
		if closer, ok := driverConn.(io.Closer); ok {
			return closer.Close()
		}
		return nil
	})
}

// DataVersion reads SQLite's data_version counter.  The counter changes when
// another connection commits; it does not change for the connection that
// performs the write.  The query therefore runs on a dedicated connection,
// not on the writer pool, so writes made through this Store are visible.
func (s *Store) DataVersion() (uint64, error) {
	queryer := s.version
	if queryer == nil {
		queryer = s.db
	}
	var version int64
	if err := queryer.QueryRow("PRAGMA data_version").Scan(&version); err != nil {
		return 0, databaseError("data version", err)
	}
	if version < 0 {
		return 0, fmt.Errorf("%w: data version is negative", ErrDatabase)
	}
	return uint64(version), nil
}

// AddCertificate records an issued certificate.
func (s *Store) AddCertificate(caID int64, certificate Certificate) error {
	ctx := context.Background()
	if err := s.validateCAAndSerial(ctx, caID, certificate.Serial); err != nil {
		return err
	}
	if err := validateNotAfter(certificate.NotAfter); err != nil {
		return err
	}
	var notAfter any
	if certificate.NotAfter != 0 {
		notAfter = certificate.NotAfter
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO certificate_"+strconv.FormatInt(caID, 10)+" (serial, not_after) VALUES (?1, ?2)",
		certificate.Serial, notAfter)
	if err != nil {
		return classifyConstraint(err, "certificate insert")
	}
	return nil
}

// GetCertificate looks up an issued certificate.
func (s *Store) GetCertificate(caID int64, serial []byte) (Certificate, error) {
	ctx := context.Background()
	if err := validateCAAndSerialOn(ctx, s.read, caID, serial); err != nil {
		return Certificate{}, err
	}
	var record Certificate
	var notAfter sql.NullInt64
	err := s.read.QueryRowContext(ctx,
		"SELECT serial, not_after FROM certificate_"+strconv.FormatInt(caID, 10)+" WHERE serial = ?1",
		serial).Scan(&record.Serial, &notAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, fmt.Errorf("%w: certificate", ErrNotFound)
	}
	if err != nil {
		return Certificate{}, databaseError("certificate lookup", err)
	}
	if notAfter.Valid {
		record.NotAfter = notAfter.Int64
	}
	return record, nil
}

// CertificateExists reports whether a certificate record exists.
func (s *Store) CertificateExists(caID int64, serial []byte) (bool, error) {
	ctx := context.Background()
	if err := validateCAAndSerialOn(ctx, s.read, caID, serial); err != nil {
		return false, err
	}
	return certificateExistsOn(ctx, s.read, caID, serial)
}

// certificateExists assumes the CA and serial have already been validated.
func (s *Store) certificateExists(ctx context.Context, caID int64, serial []byte) (bool, error) {
	return certificateExistsOn(ctx, s.db, caID, serial)
}

// certificateExistsOn is certificateExists against a specific connection pool.
func certificateExistsOn(ctx context.Context, db rowQuerier, caID int64, serial []byte) (bool, error) {
	var one int
	err := db.QueryRowContext(ctx,
		"SELECT 1 FROM certificate_"+strconv.FormatInt(caID, 10)+" WHERE serial = ?1",
		serial).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, databaseError("certificate lookup", err)
	}
	return true, nil
}

// CertificateStatus is the record and revocation state of one certificate.
// Revocation is nil when the certificate is recorded but not revoked.
type CertificateStatus struct {
	Recorded   bool
	Revocation *Revocation
}

// LookupCertificateStatus resolves a certificate and its revocation with one
// query, for the OCSP hot path.
func (s *Store) LookupCertificateStatus(caID int64, serial []byte) (CertificateStatus, error) {
	return s.LookupCertificateStatusContext(context.Background(), caID, serial)
}

// LookupCertificateStatusContext is LookupCertificateStatus with a caller
// context and the read pool.  Cancelling the context also cancels the SQLite
// query, so an HTTP timeout releases the reader connection.
func (s *Store) LookupCertificateStatusContext(ctx context.Context, caID int64, serial []byte) (CertificateStatus, error) {
	if err := validateCAAndSerialOn(ctx, s.read, caID, serial); err != nil {
		return CertificateStatus{}, err
	}
	suffix := strconv.FormatInt(caID, 10)
	var stored []byte
	var revokedAt, reason sql.NullInt64
	err := s.read.QueryRowContext(ctx,
		"SELECT c.serial, r.revoked_at, r.reason FROM certificate_"+suffix+
			" c LEFT JOIN revocation_"+suffix+" r ON r.serial = c.serial WHERE c.serial = ?1",
		serial).Scan(&stored, &revokedAt, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return CertificateStatus{}, nil
	}
	if err != nil {
		return CertificateStatus{}, databaseError("certificate status lookup", err)
	}
	status := CertificateStatus{Recorded: true}
	if revokedAt.Valid {
		status.Revocation = &Revocation{Serial: stored, RevokedAt: revokedAt.Int64}
		if reason.Valid {
			status.Revocation.Reason = int(reason.Int64)
		}
	}
	return status, nil
}

// ListCertificates returns certificate records newest first.
func (s *Store) ListCertificates(caID int64, limit int64) ([]Certificate, error) {
	ctx := context.Background()
	if err := validateCAOn(ctx, s.read, caID); err != nil {
		return nil, err
	}
	query := "SELECT serial, not_after FROM certificate_" + strconv.FormatInt(caID, 10) +
		" ORDER BY not_after DESC, serial DESC"
	var args []any
	if limit > 0 {
		query += " LIMIT ?1"
		args = append(args, limit)
	}
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, databaseError("certificate list", err)
	}
	defer rows.Close()
	var records []Certificate
	for rows.Next() {
		var record Certificate
		var notAfter sql.NullInt64
		if err := rows.Scan(&record.Serial, &notAfter); err != nil {
			return nil, databaseError("certificate list", err)
		}
		if notAfter.Valid {
			record.NotAfter = notAfter.Int64
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError("certificate list", err)
	}
	return records, nil
}

// UpdateCertificate updates the notAfter of a recorded certificate.
func (s *Store) UpdateCertificate(caID int64, certificate Certificate) error {
	ctx := context.Background()
	if err := s.validateCAAndSerial(ctx, caID, certificate.Serial); err != nil {
		return err
	}
	if err := validateNotAfter(certificate.NotAfter); err != nil {
		return err
	}
	var notAfter any
	if certificate.NotAfter != 0 {
		notAfter = certificate.NotAfter
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE certificate_"+strconv.FormatInt(caID, 10)+" SET not_after = ?2 WHERE serial = ?1",
		certificate.Serial, notAfter)
	if err != nil {
		return databaseError("certificate update", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("certificate update", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: certificate", ErrNotFound)
	}
	return nil
}

// DeleteCertificate deletes an issued-certificate record.  A still-revoked
// certificate cannot be deleted.
func (s *Store) DeleteCertificate(caID int64, serial []byte) error {
	ctx := context.Background()
	if err := s.validateCAAndSerial(ctx, caID, serial); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM certificate_"+strconv.FormatInt(caID, 10)+" WHERE serial = ?1", serial)
	if err != nil {
		if isConstraintViolation(err) {
			return fmt.Errorf("%w: certificate is still revoked", ErrConflict)
		}
		return databaseError("certificate delete", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("certificate delete", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: certificate", ErrNotFound)
	}
	return nil
}

// AddRevocation records a revoked certificate that must already be recorded.
func (s *Store) AddRevocation(caID int64, revocation Revocation) error {
	ctx := context.Background()
	if err := s.validateCARevocation(ctx, caID, revocation); err != nil {
		return err
	}
	exists, err := s.certificateExists(ctx, caID, revocation.Serial)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: certificate", ErrNotFound)
	}
	_, err = s.db.ExecContext(ctx,
		"INSERT INTO revocation_"+strconv.FormatInt(caID, 10)+" (serial, revoked_at, reason) VALUES (?1, ?2, ?3)",
		revocation.Serial, revocation.RevokedAt, revocation.Reason)
	if err != nil {
		return classifyConstraint(err, "revocation insert")
	}
	return nil
}

// GetRevocation looks up a revocation.
func (s *Store) GetRevocation(caID int64, serial []byte) (Revocation, error) {
	ctx := context.Background()
	if err := validateCAAndSerialOn(ctx, s.read, caID, serial); err != nil {
		return Revocation{}, err
	}
	var record Revocation
	var reason sql.NullInt64
	err := s.read.QueryRowContext(ctx,
		"SELECT serial, revoked_at, reason FROM revocation_"+strconv.FormatInt(caID, 10)+" WHERE serial = ?1",
		serial).Scan(&record.Serial, &record.RevokedAt, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return Revocation{}, fmt.Errorf("%w: revocation", ErrNotFound)
	}
	if err != nil {
		return Revocation{}, databaseError("revocation lookup", err)
	}
	if reason.Valid {
		record.Reason = int(reason.Int64)
	}
	return record, nil
}

// CountCertificates returns the number of certificate records of a CA without
// loading them.
func (s *Store) CountCertificates(caID int64) (int64, error) {
	ctx := context.Background()
	if err := validateCAOn(ctx, s.read, caID); err != nil {
		return 0, err
	}
	var count int64
	query := "SELECT COUNT(*) FROM certificate_" + strconv.FormatInt(caID, 10)
	if err := s.read.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return 0, databaseError("certificate count", err)
	}
	return count, nil
}

// ListRevocations returns revocation records most recent first.
func (s *Store) ListRevocations(caID int64, limit int64) ([]Revocation, error) {
	ctx := context.Background()
	if err := validateCAOn(ctx, s.read, caID); err != nil {
		return nil, err
	}
	query := "SELECT serial, revoked_at, reason FROM revocation_" + strconv.FormatInt(caID, 10) +
		" ORDER BY revoked_at DESC, serial DESC"
	var args []any
	if limit > 0 {
		query += " LIMIT ?1"
		args = append(args, limit)
	}
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, databaseError("revocation list", err)
	}
	defer rows.Close()
	var records []Revocation
	for rows.Next() {
		var record Revocation
		var reason sql.NullInt64
		if err := rows.Scan(&record.Serial, &record.RevokedAt, &reason); err != nil {
			return nil, databaseError("revocation list", err)
		}
		if reason.Valid {
			record.Reason = int(reason.Int64)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError("revocation list", err)
	}
	return records, nil
}

// CountRevocations returns the number of revocation records of a CA without
// loading them.
func (s *Store) CountRevocations(caID int64) (int64, error) {
	ctx := context.Background()
	if err := validateCAOn(ctx, s.read, caID); err != nil {
		return 0, err
	}
	var count int64
	query := "SELECT COUNT(*) FROM revocation_" + strconv.FormatInt(caID, 10)
	if err := s.read.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return 0, databaseError("revocation count", err)
	}
	return count, nil
}

// UpdateRevocation updates the revocation time and reason.
func (s *Store) UpdateRevocation(caID int64, revocation Revocation) error {
	ctx := context.Background()
	if err := s.validateCARevocation(ctx, caID, revocation); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx,
		"UPDATE revocation_"+strconv.FormatInt(caID, 10)+" SET revoked_at = ?2, reason = ?3 WHERE serial = ?1",
		revocation.Serial, revocation.RevokedAt, revocation.Reason)
	if err != nil {
		return databaseError("revocation update", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("revocation update", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: revocation", ErrNotFound)
	}
	return nil
}

// DeleteRevocation deletes a revocation record.
func (s *Store) DeleteRevocation(caID int64, serial []byte) error {
	ctx := context.Background()
	if err := s.validateCAAndSerial(ctx, caID, serial); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM revocation_"+strconv.FormatInt(caID, 10)+" WHERE serial = ?1", serial)
	if err != nil {
		return databaseError("revocation delete", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return databaseError("revocation delete", err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: revocation", ErrNotFound)
	}
	return nil
}
