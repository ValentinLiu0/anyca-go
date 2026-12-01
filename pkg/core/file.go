/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"errors"
	"os"
	"path/filepath"
)

func joinPath(directory, name string) string {
	return filepath.Join(directory, name)
}

// Shared publish directory modes.  os.ModeSetgid (not the numeric 0o2000 bit)
// is what os.Chmod and os.MkdirAll honour in a FileMode.
const (
	crlPublishDirMode     = os.ModeSetgid | 0o770
	cacertsPublishDirMode = os.ModeSetgid | 0o775
)

// makeDirs creates directory and enforces mode on every component it had to
// create.  os.MkdirAll applies the process umask, which normally clears the
// group write bit; publish directories are shared by root and the service
// account, so the requested mode must survive the umask.  Existing
// directories are left alone because an operator may have chosen their
// permissions.
func makeDirs(directory string, mode os.FileMode) error {
	directory = filepath.Clean(directory)
	var created []string
	for current := directory; ; current = filepath.Dir(current) {
		_, err := os.Stat(current)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		created = append(created, current)
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	if err := os.MkdirAll(directory, mode); err != nil {
		return err
	}
	// Chmod from the topmost created directory down, so a newly created
	// publish root is writable by the group as well.
	for index := len(created) - 1; index >= 0; index-- {
		if err := os.Chmod(created[index], mode); err != nil {
			return err
		}
	}
	return nil
}
