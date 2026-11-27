#!/usr/bin/env bash

# SPDX-License-Identifier: MIT
#
# SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>

# Build anyca-cli and anyca-server directly for the native Linux host.
# The program is pure Go, so no C toolchain is needed.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

revision="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
ldflags="-X github.com/ValentinLiu0/anyca/pkg/version.Revision=${revision}"

mkdir -p out

CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$ldflags" -o out/anyca-cli ./cmd/anyca-cli
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$ldflags" -o out/anyca-server ./cmd/anyca-server
