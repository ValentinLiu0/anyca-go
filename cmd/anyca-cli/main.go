/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Command anyca-cli manages AnyCA CA configurations, certificates, CRLs and
// HSM tokens.
package main

import (
	"os"

	"github.com/ValentinLiu0/anyca/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args, os.Stdout, os.Stderr))
}
