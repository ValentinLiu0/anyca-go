#!/usr/bin/env bash

# SPDX-License-Identifier: MIT
#
# SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>

# Cross-compile anyca-cli and anyca-server for windows/amd64 on Linux.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

revision="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
ldflags="-X github.com/ValentinLiu0/anyca/pkg/version.Revision=${revision}"

export CGO_ENABLED=0 GOOS=windows GOARCH=amd64
mkdir -p out

go build -trimpath -buildvcs=false -ldflags "$ldflags" -o out/anyca-cli-windows-amd64.exe ./cmd/anyca-cli
go build -trimpath -buildvcs=false -ldflags "$ldflags" -o out/anyca-server-windows-amd64.exe ./cmd/anyca-server
