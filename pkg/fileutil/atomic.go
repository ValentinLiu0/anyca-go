/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package fileutil provides small filesystem helpers shared by the CLI and
// the core library.
package fileutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// InstalledError reports that WriteFileAtomic placed the file at its
// destination but could not flush the directory entry.  The file is complete
// and visible, but the rename may not survive a crash.  Callers that commit
// related state (for example a certificate record) must not roll that state
// back when this error is returned.
type InstalledError struct {
	Cause error
}

func (e *InstalledError) Error() string {
	return fmt.Sprintf("file installed but the directory could not be synced: %v", e.Cause)
}

func (e *InstalledError) Unwrap() error { return e.Cause }

// Installed reports whether err means the file was written and renamed into
// place even though the following durability step failed.
func Installed(err error) bool {
	var installed *InstalledError
	return errors.As(err, &installed)
}

// directorySync flushes a renamed directory entry.  It is a variable so tests
// can simulate a failed flush.
var directorySync = syncDirectory

// WriteFileAtomic writes data to a temporary file in the same directory and
// renames it over path, so readers never observe a partial file.
func WriteFileAtomic(path string, data []byte, permission os.FileMode) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(temp)
	}
	if err := file.Chmod(permission); err != nil {
		cleanup()
		return err
	}
	if _, err := file.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	// Flush the directory entry so the rename survives a crash.  The file is
	// already in place at this point; report the distinction so callers do not
	// roll back state that describes a file which now exists.
	if err := directorySync(directory); err != nil {
		return &InstalledError{Cause: err}
	}
	return nil
}
