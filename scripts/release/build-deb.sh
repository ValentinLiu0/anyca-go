#!/usr/bin/env bash

# SPDX-License-Identifier: MIT
#
# SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>

# Build a minimal Debian package for anyca-cli and anyca-server.
#
# Usage:
#   scripts/release/build-deb.sh
#   ARCH=arm64 VERSION=0.1.0 scripts/release/build-deb.sh
#
# The package version is "<version>+<revision>", where revision is the short
# Git commit hash (or "unknown" outside a Git repository).
#
# Package layout:
#   /usr/bin/anyca-cli, /usr/bin/anyca-server
#   /etc/anyca/{hsm-providers,certificate-profile,server}.yaml
#   /opt/anyca/{store.db,crl,cacerts}  (runtime state, created by postinst)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

version="${VERSION:-$(awk -F'"' '/^const Version = "/ { print $2; exit }' pkg/version/version.go)}"
version="${version:-0.1.0}"
maintainer="${DEB_MAINTAINER:-AnyCA maintainers <anyca@localhost>}"
arch="${ARCH:-$(dpkg --print-architecture)}"
case "$arch" in
	amd64) goarch=amd64 ;;
	arm64) goarch=arm64 ;;
	*)
		echo "unsupported Debian architecture: $arch" >&2
		exit 1
		;;
esac

revision="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
deb_version="${version}+${revision}"
ldflags="-X github.com/ValentinLiu0/anyca/pkg/version.Revision=${revision}"

build="$(mktemp -d)"
trap 'rm -rf "$build"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
	go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$build/anyca-cli" ./cmd/anyca-cli
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
	go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$build/anyca-server" ./cmd/anyca-server

pkg="$build/pkg"
mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/etc/anyca"

install -m 0755 "$build/anyca-cli" "$build/anyca-server" "$pkg/usr/bin/"
install -m 0644 hsm-providers.yaml "$pkg/etc/anyca/hsm-providers.yaml"
install -m 0644 certificate-profile.yaml "$pkg/etc/anyca/certificate-profile.yaml"
install -m 0644 server.example.yaml "$pkg/etc/anyca/server.yaml"

cat >"$pkg/DEBIAN/control" <<EOF
Package: anyca
Version: ${deb_version}
Architecture: ${arch}
Maintainer: ${maintainer}
Installed-Size: $(du -sk "$pkg" | cut -f1)
Depends: adduser, softhsm2
Section: admin
Priority: optional
Description: CA management tool and OCSP responder using PKCS #11 tokens
 AnyCA creates and manages X.509 CAs whose private keys live in a PKCS #11
 HSM, issues certificates from PKCS #10 requests, publishes CRLs and serves
 OCSP responses.  This package installs anyca-cli and anyca-server.
EOF

cat >"$pkg/DEBIAN/conffiles" <<'EOF'
/etc/anyca/hsm-providers.yaml
/etc/anyca/certificate-profile.yaml
/etc/anyca/server.yaml
EOF

cat >"$pkg/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

# The package depends on softhsm2, which provides the softhsm group, the
# default /etc/softhsm/softhsm2.conf and the /var/lib/softhsm/tokens
# directory (mode 2770, group softhsm).
if ! getent group anyca >/dev/null; then
	addgroup --system anyca
fi
if ! getent passwd anyca >/dev/null; then
	adduser --system --ingroup anyca --home /opt/anyca --no-create-home \
		--disabled-login --gecos "AnyCA" anyca
fi

# Group membership lets the service account read the SoftHSM configuration
# and traverse the token directory.  SoftHSM token objects are owner-only:
# initialize the token as anyca, or grant anyca access to an existing token
# directory, before using it with this package.
if getent group softhsm >/dev/null; then
	adduser anyca softhsm >/dev/null 2>&1 || true
fi

# Runtime state.  The setgid bit keeps new files in the shared anyca group,
# so root and the service account can both use them.
if [ ! -d /opt/anyca ]; then
	install -d -o root -g anyca -m 2770 /opt/anyca
fi
for dir in crl cacerts; do
	if [ ! -d "/opt/anyca/$dir" ]; then
		install -d -o root -g anyca -m 2770 "/opt/anyca/$dir"
	fi
done

# Create the store once with 0660 root:anyca.  The programs never chmod an
# existing store, so this ownership survives whatever user opens it.
if [ ! -e /opt/anyca/store.db ]; then
	install -o root -g anyca -m 0660 /dev/null /opt/anyca/store.db
fi

exit 0
EOF
chmod 0755 "$pkg/DEBIAN/postinst"

mkdir -p out
output="out/anyca_${deb_version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$pkg" "$output"
echo "created $output"
