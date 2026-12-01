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
#   /usr/lib/systemd/system/anyca-server.service
#   /etc/anyca/{hsm-providers,certificate-profile,server}.yaml
#   /opt/anyca/{store.db,crl,cacerts}  (runtime state, created by postinst)
#
# The service is installed but not enabled or started; postinst prints the
# commands the administrator has to run after reviewing the configuration.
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
mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/usr/lib/systemd/system" "$pkg/etc/anyca"

install -m 0755 "$build/anyca-cli" "$build/anyca-server" "$pkg/usr/bin/"
install -m 0644 hsm-providers.yaml "$pkg/etc/anyca/hsm-providers.yaml"
install -m 0644 certificate-profile.yaml "$pkg/etc/anyca/certificate-profile.yaml"
install -m 0644 server.example.yaml "$pkg/etc/anyca/server.yaml"

cat >"$pkg/usr/lib/systemd/system/anyca-server.service" <<'EOF'
[Unit]
Description=AnyCA OCSP responder and CRL publisher
Documentation=https://github.com/ValentinLiu0/anyca
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=anyca
Group=anyca
ExecStart=/usr/bin/anyca-server -d /opt/anyca/store.db -m /etc/anyca/hsm-providers.yaml -s /etc/anyca/server.yaml
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$pkg/usr/lib/systemd/system/anyca-server.service"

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

# Earlier releases created per-CA publish directories with the process umask,
# which leaves them root-owned and not group-writable.  Normalize the
# package-owned tree so the anyca service account can publish there too.
for dir in /opt/anyca/crl /opt/anyca/cacerts; do
	[ -d "$dir" ] || continue
	find "$dir" -type d -exec chmod 2770 {} + -exec chgrp anyca {} +
	find "$dir" -type f -name .crl.lock -exec chmod 0660 {} + -exec chgrp anyca {} +
done

# The unit is installed but deliberately left disabled and stopped: the
# administrator has to review the configuration and initialize the token
# first.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi

cat <<'MSG'

AnyCA server is installed but has NOT been enabled or started.
Review /etc/anyca/server.yaml and /etc/anyca/hsm-providers.yaml, and make
sure the anyca user can access the SoftHSM token. Then enable and start the
service:

    systemctl enable --now anyca-server

Check its status and logs with:

    systemctl status anyca-server
    journalctl -u anyca-server

MSG

exit 0
EOF
chmod 0755 "$pkg/DEBIAN/postinst"

cat >"$pkg/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

# Stop the service on removal; it is only enabled manually, so there is
# nothing to disable while upgrading.
case "$1" in
remove | purge)
	if [ -d /run/systemd/system ]; then
		systemctl stop anyca-server.service >/dev/null 2>&1 || true
	fi
	;;
esac

exit 0
EOF
chmod 0755 "$pkg/DEBIAN/prerm"

cat >"$pkg/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

case "$1" in
remove | purge)
	if [ -d /run/systemd/system ]; then
		systemctl disable anyca-server.service >/dev/null 2>&1 || true
		systemctl daemon-reload >/dev/null 2>&1 || true
	fi
	;;
esac

exit 0
EOF
chmod 0755 "$pkg/DEBIAN/postrm"

mkdir -p out
output="out/anyca_${deb_version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$pkg" "$output"
echo "created $output"
