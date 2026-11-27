//go:build windows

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

	"golang.org/x/sys/windows"
)

// ReadPINFile reads a PIN from a regular file.  Reparse points (symbolic
// links) are rejected; the file's Windows ACL governs who may read it.
// Trailing CR/LF bytes are stripped; the result must not be empty.
func ReadPINFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("PIN source path is empty")
	}
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", fmt.Errorf("cannot open %s: %v", path, err)
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", fmt.Errorf("cannot open %s: %v", path, err)
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()

	var attributes windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &attributes); err != nil {
		return "", fmt.Errorf("cannot read %s: %v", path, err)
	}
	if attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", fmt.Errorf("PIN source %s must not be a reparse point", path)
	}
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("cannot read %s: %v", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("PIN source %s must be a regular file", path)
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
