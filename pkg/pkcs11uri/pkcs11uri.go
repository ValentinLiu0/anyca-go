/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package pkcs11uri parses and builds RFC 7512-style PKCS #11 URIs with the
// AnyCA provider extension.
package pkcs11uri

import (
	"errors"
	"fmt"
	"strings"
)

// URI is a parsed PKCS #11 key URI.
type URI struct {
	Provider     string
	Token        string
	Object       string
	Model        string
	Serial       string
	Manufacturer string
	Type         string
	PIN          string
	PINSource    string
}

type seen struct {
	provider     bool
	token        bool
	object       bool
	model        bool
	serial       bool
	manufacturer bool
	typ          bool
	pinValue     bool
	pinSource    bool
}

// Parse parses a PKCS #11 URI.  It requires token, object and exactly one of
// pin-value and pin-source, plus provider, model or serial.  pin-source is
// recorded, not read; call ReadPINFile to obtain the PIN.
func Parse(text string) (*URI, error) {
	if len(text) < 7 || !strings.EqualFold(text[:7], "pkcs11:") {
		return nil, errors.New("invalid PKCS #11 URI (expected pkcs11:...)")
	}
	if len(text) == 7 {
		return nil, errors.New("empty PKCS #11 URI")
	}
	uri := &URI{}
	path := text[7:]
	query := ""
	if index := strings.IndexByte(path, '?'); index >= 0 {
		query = path[index+1:]
		path = path[:index]
	}

	var s seen
	if err := parseAttributes(uri, path, ';', false, &s); err != nil {
		return nil, err
	}
	if query != "" {
		if err := parseAttributes(uri, query, '&', true, &s); err != nil {
			return nil, err
		}
	}
	if s.pinValue && s.pinSource {
		return nil, errors.New("pin-value and pin-source are mutually exclusive")
	}
	if !s.token || !s.object || (!s.pinValue && !s.pinSource) {
		return nil, errors.New("PKCS #11 URI requires token, object and pin-value or pin-source")
	}
	if !s.provider && !s.model && !s.serial {
		return nil, errors.New("PKCS #11 URI requires provider, model or serial")
	}
	return uri, nil
}

func parseAttributes(uri *URI, component string, separator byte, query bool, s *seen) error {
	cursor := component
	for cursor != "" {
		attribute := cursor
		if index := strings.IndexByte(cursor, separator); index >= 0 {
			attribute = cursor[:index]
			cursor = cursor[index+1:]
			if cursor == "" {
				return errors.New("empty attribute in PKCS #11 URI")
			}
		} else {
			cursor = ""
		}
		equals := strings.IndexByte(attribute, '=')
		if equals <= 0 {
			return fmt.Errorf("malformed attribute %q in PKCS #11 URI", attribute)
		}
		name := attribute[:equals]
		value, err := decode(attribute[equals+1:])
		if err != nil {
			return err
		}
		if value == "" {
			return fmt.Errorf("empty value for %q in PKCS #11 URI", name)
		}
		if err := storeAttribute(uri, name, value, query, s); err != nil {
			return err
		}
	}
	return nil
}

func once(flag *bool, name string) error {
	if *flag {
		return fmt.Errorf("duplicate attribute %q in PKCS #11 URI", name)
	}
	*flag = true
	return nil
}

func storeAttribute(uri *URI, name, value string, query bool, s *seen) error {
	// RFC 7512 attribute names are case-insensitive; values stay as written.
	lower := strings.ToLower(name)
	switch lower {
	case "pin-value":
		if err := once(&s.pinValue, name); err != nil {
			return err
		}
		uri.PIN = value
		return nil
	case "pin-source":
		if err := once(&s.pinSource, name); err != nil {
			return err
		}
		uri.PINSource = value
		return nil
	}
	if query {
		return fmt.Errorf("unknown query attribute %q in PKCS #11 URI", name)
	}
	switch lower {
	case "provider":
		if err := once(&s.provider, name); err != nil {
			return err
		}
		uri.Provider = value
	case "token":
		if err := once(&s.token, name); err != nil {
			return err
		}
		uri.Token = value
	case "object":
		if err := once(&s.object, name); err != nil {
			return err
		}
		uri.Object = value
	case "model":
		if err := once(&s.model, name); err != nil {
			return err
		}
		uri.Model = value
	case "serial":
		if err := once(&s.serial, name); err != nil {
			return err
		}
		uri.Serial = value
	case "manufacturer":
		if err := once(&s.manufacturer, name); err != nil {
			return err
		}
		uri.Manufacturer = value
	case "type":
		if err := once(&s.typ, name); err != nil {
			return err
		}
		if value != "private" {
			return errors.New("PKCS #11 URI type must be private")
		}
		uri.Type = value
	default:
		return fmt.Errorf("unknown attribute %q in PKCS #11 URI", name)
	}
	return nil
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

func decode(text string) (string, error) {
	var builder strings.Builder
	builder.Grow(len(text))
	for i := 0; i < len(text); i++ {
		if text[i] != '%' {
			builder.WriteByte(text[i])
			continue
		}
		if i+2 >= len(text) {
			return "", errors.New("truncated % escape in PKCS #11 URI")
		}
		high := hexDigit(text[i+1])
		low := hexDigit(text[i+2])
		if high < 0 || low < 0 {
			return "", errors.New("invalid % escape in PKCS #11 URI")
		}
		b := byte(high<<4 | low)
		if b == 0 {
			return "", errors.New("NUL byte in PKCS #11 URI")
		}
		builder.WriteByte(b)
		i += 2
	}
	return builder.String(), nil
}

func unreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

// Escape percent-encodes one URI attribute value.
func Escape(value string) string {
	const hex = "0123456789ABCDEF"
	var builder strings.Builder
	builder.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if unreserved(c) {
			builder.WriteByte(c)
		} else {
			builder.WriteByte('%')
			builder.WriteByte(hex[c>>4])
			builder.WriteByte(hex[c&0x0f])
		}
	}
	return builder.String()
}

// Build builds a key URI.  pinSource and pinValue are mutually exclusive.
func Build(provider, token, label, pinSource, pinValue string) string {
	text := "pkcs11:provider=" + Escape(provider) +
		";token=" + Escape(token) +
		";object=" + Escape(label)
	if pinSource != "" {
		text += "?pin-source=" + Escape(pinSource)
	} else if pinValue != "" {
		text += "?pin-value=" + Escape(pinValue)
	}
	return text
}

// ResolvePIN returns the PIN carried by the URI, reading pin-source when
// needed.
func (u *URI) ResolvePIN() (string, error) {
	if u.PINSource != "" {
		return ReadPINFile(u.PINSource)
	}
	if u.PIN == "" {
		return "", errors.New("PKCS #11 URI has no PIN")
	}
	return u.PIN, nil
}
