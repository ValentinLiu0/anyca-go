//go:build windows

/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package fileutil

// syncDirectory is a no-op on Windows, where directory handles cannot be
// flushed with FlushFileBuffers.
func syncDirectory(string) error { return nil }
