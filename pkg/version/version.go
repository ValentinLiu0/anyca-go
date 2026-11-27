/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package version exposes the AnyCA version string.
package version

import "runtime/debug"

// Version is the semantic version of this implementation.
const Version = "0.1.0"

// Revision identifies the build as the short git commit.  The link step may
// set it explicitly:
//
//	go build -ldflags "-X github.com/ValentinLiu0/anyca/pkg/version.Revision=<hash>"
//
// Otherwise it is taken from the VCS stamp that go build embeds when the
// source is inside a git checkout.  Without a commit it stays "unknown".
var Revision = "unknown"

func init() {
	if Revision != "unknown" {
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	for _, setting := range info.Settings {
		if setting.Key != "vcs.revision" || setting.Value == "" {
			continue
		}
		revision := setting.Value
		if len(revision) > 7 {
			revision = revision[:7]
		}
		Revision = revision
		return
	}
}

// String returns the full version as MAJOR.MINOR.PATCH-revision.
func String() string {
	return Version + "-" + Revision
}
