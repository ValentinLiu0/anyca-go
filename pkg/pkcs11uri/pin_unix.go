//go:build unix

/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package pkcs11uri

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ReadPINFile reads a PIN from a regular file.  The file must not be a
// symbolic link, must be owned by the invoking user or root, and must not
// grant any group or other permission bits.  Trailing CR/LF bytes are
// stripped; the result must not be empty.
func ReadPINFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("PIN source path is empty")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("cannot open %s: %v", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("cannot read %s: %v", path, err)
	}
	// os.FileInfo.Sys is a *syscall.Stat_t, which is not the same type as
	// unix.Stat_t, so query the descriptor through x/sys directly.
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return "", fmt.Errorf("cannot read %s: %v", path, err)
	}
	if !info.Mode().IsRegular() ||
		(stat.Uid != uint32(os.Geteuid()) && stat.Uid != 0) ||
		info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("PIN source %s must be a regular file owned by the current user with no group or other permissions", path)
	}
	if info.Size() <= 0 || info.Size() > 1024*1024 {
		return "", fmt.Errorf("invalid file size for %s", path)
	}
	data := make([]byte, info.Size())
	defer func() {
		for i := range data {
			data[i] = 0
		}
	}()
	n, err := file.Read(data)
	if err != nil || n != len(data) {
		return "", fmt.Errorf("cannot read %s", path)
	}
	for _, b := range data {
		if b == 0 {
			return "", fmt.Errorf("PIN source %s contains a NUL byte", path)
		}
	}
	length := len(data)
	for length > 0 && (data[length-1] == '\n' || data[length-1] == '\r') {
		length--
	}
	if length == 0 {
		return "", fmt.Errorf("PIN source %s is empty", path)
	}
	pin := string(data[:length])
	return pin, nil
}
