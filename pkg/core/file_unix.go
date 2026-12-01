//go:build unix

/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// fileLock serializes CRL publication across processes that share a publish
// directory.
type fileLock struct {
	file *os.File
}

func lockFile(path string) (*fileLock, error) {
	// O_NOFOLLOW keeps a writable publish directory from redirecting the
	// chmod below (or the lock) to another file through a symlink.
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o660)
	if err != nil {
		return nil, fmt.Errorf("cannot open lock file %s: %w", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("cannot open lock file %s", path)
	}
	// The lock is shared by root and the service account.  File creation is
	// masked by the umask, so set the mode explicitly; a file created by an
	// older package version may also still be owner-only.
	if err := file.Chmod(0o660); err != nil {
		info, infoErr := file.Stat()
		if infoErr != nil || info.Mode().Perm()&0o060 != 0o060 {
			_ = file.Close()
			return nil, fmt.Errorf("cannot make %s group-writable: %w", path, err)
		}
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("cannot lock %s: %w", path, err)
	}
	return &fileLock{file: file}, nil
}

func (l *fileLock) release() {
	if l == nil || l.file == nil {
		return
	}
	if err := unix.Flock(int(l.file.Fd()), unix.LOCK_UN); err != nil && !errors.Is(err, unix.EBADF) {
		_ = err
	}
	_ = l.file.Close()
	l.file = nil
}
