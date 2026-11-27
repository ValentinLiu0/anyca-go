//go:build !windows

/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package fileutil

import (
	"errors"
	"os"
	"syscall"
)

// syncDirectory flushes a directory after a rename so the new entry is
// durable.  Filesystems that reject directory fsync with EINVAL are treated
// as best effort.
func syncDirectory(directory string) error {
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil && !errors.Is(syncErr, syscall.EINVAL) {
		return syncErr
	}
	return closeErr
}
