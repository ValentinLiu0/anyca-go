/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package fileutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomicReplacesFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "output")
	if err := WriteFileAtomic(path, []byte("first"), 0o600); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if permission := info.Mode().Perm(); permission != 0o600 {
			t.Errorf("permission = %o, want 600", permission)
		}
	}
	if err := WriteFileAtomic(path, []byte("second"), 0o644); err != nil {
		t.Fatalf("second write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second" {
		t.Errorf("content = %q, want %q", data, "second")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "output" {
		t.Errorf("directory entries = %v, want only output", entries)
	}
}

func TestWriteFileAtomicMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "output")
	err := WriteFileAtomic(path, []byte("data"), 0o644)
	if err == nil {
		t.Fatal("write to a missing directory succeeded")
	}
	if Installed(err) {
		t.Errorf("Installed(%v) = true for a write that never reached the destination", err)
	}
}

// TestWriteFileAtomicReportsInstalledOnDirectorySyncFailure is the regression
// test for callers that used to roll back a certificate record when only the
// final directory flush failed, even though the file was already renamed into
// place.  Installed must report that distinction and the file must exist.
func TestWriteFileAtomicReportsInstalledOnDirectorySyncFailure(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "output")
	syncErr := errors.New("directory sync failed")
	original := directorySync
	directorySync = func(string) error { return syncErr }
	t.Cleanup(func() { directorySync = original })

	err := WriteFileAtomic(path, []byte("data"), 0o600)
	if err == nil {
		t.Fatal("write succeeded despite a directory sync failure")
	}
	if !Installed(err) {
		t.Fatalf("Installed(%v) = false, want true", err)
	}
	if !errors.Is(err, syncErr) {
		t.Errorf("error does not wrap the sync failure: %v", err)
	}
	var installed *InstalledError
	if !errors.As(err, &installed) {
		t.Fatalf("error is not an InstalledError: %v", err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("the installed file is missing: %v", readErr)
	}
	if string(data) != "data" {
		t.Errorf("content = %q, want %q", data, "data")
	}
}
