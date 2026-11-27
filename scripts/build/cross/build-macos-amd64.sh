#!/usr/bin/env bash

# SPDX-License-Identifier: MIT
#
# SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>

# Cross-compile anyca-cli and anyca-server for macos/amd64 on Linux.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

revision="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
ldflags="-X github.com/ValentinLiu0/anyca/pkg/version.Revision=${revision}"

export CGO_ENABLED=0 GOOS=darwin GOARCH=amd64
mkdir -p out

go build -trimpath -buildvcs=false -ldflags "$ldflags" -o out/anyca-cli-macos-amd64 ./cmd/anyca-cli
go build -trimpath -buildvcs=false -ldflags "$ldflags" -o out/anyca-server-macos-amd64 ./cmd/anyca-server
