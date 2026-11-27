/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package x509util provides the X.509 primitives shared by the certificate,
// CRL and OCSP packages: object identifiers, distinguished names, serial
// numbers, extensions, signature schemes and signature verification.  It
// depends only on the standard library.
package x509util

import "crypto/x509"

// IsCACertificate reports whether certificate is a CA in the sense of
// OpenSSL's X509_check_ca: basicConstraints wins, then keyUsage keyCertSign,
// and a version 1 certificate is accepted as a legacy CA.
func IsCACertificate(certificate *x509.Certificate) bool {
	if certificate == nil {
		return false
	}
	if certificate.BasicConstraintsValid {
		return certificate.IsCA
	}
	if certificate.KeyUsage != 0 {
		return certificate.KeyUsage&x509.KeyUsageCertSign != 0
	}
	return certificate.Version == 1
}
