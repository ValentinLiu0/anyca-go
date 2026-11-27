/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package ca

import (
	"errors"
	"strings"
)

// DefaultOCSPSignerSubject builds the default subject
// "CN=<CA name> OCSP Signer", escaping the CA name as an RFC 2253 value.
func DefaultOCSPSignerSubject(caName string) (string, error) {
	if caName == "" {
		return "", errors.New("the CA name must not be empty")
	}
	var builder strings.Builder
	builder.WriteString("CN=")
	for i := 0; i < len(caName); i++ {
		c := caName[i]
		switch c {
		case ',', '+', '"', '\\', '<', '>', ';', '=':
			builder.WriteByte('\\')
		case '#', ' ':
			if i == 0 {
				builder.WriteByte('\\')
			}
		}
		builder.WriteByte(c)
	}
	builder.WriteString(" OCSP Signer")
	return builder.String(), nil
}
