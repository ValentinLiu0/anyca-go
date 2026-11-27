/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Command anyca-server serves OCSP responses and publishes CRLs for the
// configured CAs.
package main

import (
	"os"

	"github.com/ValentinLiu0/anyca/internal/server"
)

func main() {
	os.Exit(server.Main(os.Args, os.Stdout, os.Stderr))
}
