/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"errors"
	"fmt"
)

// KeyUsage is an X.509 keyUsage bit mask.
type KeyUsage uint32

const (
	KUDigitalSignature KeyUsage = 1 << iota
	KUNonRepudiation
	KUKeyEncipherment
	KUDataEncipherment
	KUKeyAgreement
	KUKeyCertSign
	KUCRLSign
	KUEncipherOnly
	KUDecipherOnly

	// KUMax is the mask of all defined key usage bits.
	KUMax = KUDigitalSignature | KUNonRepudiation | KUKeyEncipherment |
		KUDataEncipherment | KUKeyAgreement | KUKeyCertSign |
		KUCRLSign | KUEncipherOnly | KUDecipherOnly
)

var keyUsageNames = map[string]KeyUsage{
	"digitalSignature":  KUDigitalSignature,
	"nonRepudiation":    KUNonRepudiation,
	"contentCommitment": KUNonRepudiation,
	"keyEncipherment":   KUKeyEncipherment,
	"dataEncipherment":  KUDataEncipherment,
	"keyAgreement":      KUKeyAgreement,
	"keyCertSign":       KUKeyCertSign,
	"cRLSign":           KUCRLSign,
	"encipherOnly":      KUEncipherOnly,
	"decipherOnly":      KUDecipherOnly,
}

// ParseKeyUsageName maps a certificate profile basic_usages name to a bit.
func ParseKeyUsageName(name string) (KeyUsage, error) {
	if bit, ok := keyUsageNames[name]; ok {
		return bit, nil
	}
	return 0, fmt.Errorf("unknown key usage: %s", name)
}

// ParseKeyUsages maps a list of names to a mask.  The list must not be empty.
func ParseKeyUsages(names []string) (KeyUsage, error) {
	if len(names) == 0 {
		return 0, errors.New("a key usage profile needs at least one usage")
	}
	var usage KeyUsage
	for _, name := range names {
		bit, err := ParseKeyUsageName(name)
		if err != nil {
			return 0, err
		}
		usage |= bit
	}
	return usage, nil
}
