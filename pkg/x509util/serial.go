/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxSerialLength is the largest certificate serial in bytes.
	MaxSerialLength = 20
	// RandomSerialLength is the number of random serial bytes generated
	// when no serial is supplied.
	RandomSerialLength = 16
)

// ValidateSerial checks an X.509 serial number: positive, at most 20 bytes,
// and with the high bit clear when exactly 20 bytes long.
func ValidateSerial(serial []byte) error {
	if len(serial) == 0 || len(serial) > MaxSerialLength {
		return errors.New("the certificate serial is too long")
	}
	if len(serial) == MaxSerialLength && serial[0]&0x80 != 0 {
		return errors.New("the certificate serial is too long")
	}
	for _, b := range serial {
		if b != 0 {
			return nil
		}
	}
	return errors.New("the certificate serial must be positive")
}

// RandomSerial returns a fresh positive serial.  The high bit of the first
// byte is cleared so the DER encoding never grows past 16 bytes.
func RandomSerial() ([]byte, error) {
	serial := make([]byte, RandomSerialLength)
	if _, err := io.ReadFull(rand.Reader, serial); err != nil {
		return nil, fmt.Errorf("cannot generate the certificate serial: %w", err)
	}
	serial[0] &= 0x7f
	nonzero := false
	for _, b := range serial {
		if b != 0 {
			nonzero = true
			break
		}
	}
	if !nonzero {
		serial[len(serial)-1] = 0x01
	}
	return serial, nil
}

// ParseSerialHex parses the command-line serial syntax: an optional 0x
// prefix, hexadecimal digits, leading zeros stripped, and an odd number of
// digits padded on the left with one nibble.
func ParseSerialHex(text string) ([]byte, error) {
	if len(text) >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X') {
		text = text[2:]
	}
	if text == "" {
		return nil, errors.New("invalid serial")
	}
	for i := 0; i < len(text); i++ {
		if hexNibble(text[i]) < 0 {
			return nil, fmt.Errorf("invalid serial: %s", text)
		}
	}
	for len(text) > 1 && text[0] == '0' {
		text = text[1:]
	}
	odd := len(text)%2 != 0
	size := (len(text) + 1) / 2
	serial := make([]byte, size)
	position := 0
	if odd {
		serial[position] = byte(hexNibble(text[0]))
		position++
		text = text[1:]
	}
	for ; len(text) > 0; text = text[2:] {
		serial[position] = byte(hexNibble(text[0])<<4 | hexNibble(text[1]))
		position++
	}
	return serial, nil
}

func hexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// SerialHex returns the upper-case hexadecimal spelling used by the CLI.
func SerialHex(serial []byte) string {
	const digits = "0123456789ABCDEF"
	out := make([]byte, len(serial)*2)
	for i, b := range serial {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}
