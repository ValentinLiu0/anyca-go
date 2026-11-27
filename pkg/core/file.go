/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"os"
	"path/filepath"
)

func joinPath(directory, name string) string {
	return filepath.Join(directory, name)
}

func makeDirs(directory string) error {
	return os.MkdirAll(directory, 0o755)
}
