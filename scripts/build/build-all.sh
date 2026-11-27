#!/usr/bin/env bash

# SPDX-License-Identifier: MIT
#
# SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>

# Build the native Linux binaries and every cross target.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

echo "Build all targets!"

failed=()
for script in ./scripts/build/build-native-linux.sh ./scripts/build/cross/build-*.sh; do
	echo "==> ${script#./}"
	if ! "$script"; then
		failed+=("$script")
	fi
done

if [ "${#failed[@]}" -ne 0 ]; then
	echo "failed: ${failed[*]}" >&2
	exit 1
fi
