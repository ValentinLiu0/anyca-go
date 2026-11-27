/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// stringType is the ASN.1 string encoding chosen for a DN attribute.
type stringType int

const (
	stringUTF8      stringType = 12
	stringPrintable stringType = 19
	stringIA5       stringType = 22
)

type dnAttribute struct {
	oid  asn1.ObjectIdentifier
	kind stringType
}

// dnAttributes maps the OpenSSL names and short names accepted in subject
// and issuer strings.  The string types match OpenSSL's defaults.
var dnAttributes = map[string]dnAttribute{
	"CN":                     dnAttribute{OIDCommonName, stringUTF8},
	"commonName":             dnAttribute{OIDCommonName, stringUTF8},
	"C":                      dnAttribute{OIDCountryName, stringPrintable},
	"countryName":            dnAttribute{OIDCountryName, stringPrintable},
	"L":                      dnAttribute{OIDLocalityName, stringUTF8},
	"localityName":           dnAttribute{OIDLocalityName, stringUTF8},
	"ST":                     dnAttribute{OIDStateOrProvince, stringUTF8},
	"stateOrProvinceName":    dnAttribute{OIDStateOrProvince, stringUTF8},
	"street":                 dnAttribute{OIDStreetAddress, stringUTF8},
	"streetAddress":          dnAttribute{OIDStreetAddress, stringUTF8},
	"O":                      dnAttribute{OIDOrganizationName, stringUTF8},
	"organizationName":       dnAttribute{OIDOrganizationName, stringUTF8},
	"OU":                     dnAttribute{OIDOrganizationalUnit, stringUTF8},
	"organizationalUnitName": dnAttribute{OIDOrganizationalUnit, stringUTF8},
	"serialNumber":           dnAttribute{OIDSerialNumber, stringPrintable},
	"DC":                     dnAttribute{OIDDomainComponent, stringIA5},
	"domainComponent":        dnAttribute{OIDDomainComponent, stringIA5},
	"UID":                    dnAttribute{OIDUserID, stringUTF8},
	"userId":                 dnAttribute{OIDUserID, stringUTF8},
	"emailAddress":           dnAttribute{OIDEmailAddress, stringIA5},
	"email":                  dnAttribute{OIDEmailAddress, stringIA5},
	"title":                  dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 12}, stringUTF8},
	"description":            dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 13}, stringUTF8},
	"businessCategory":       dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 15}, stringUTF8},
	"postalCode":             dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 17}, stringUTF8},
	"surname":                dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 4}, stringUTF8},
	"givenName":              dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 42}, stringUTF8},
	"initials":               dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 43}, stringUTF8},
	"generationQualifier":    dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 44}, stringUTF8},
	"dnQualifier":            dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 46}, stringPrintable},
	"pseudonym":              dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 65}, stringUTF8},
	"organizationIdentifier": dnAttribute{asn1.ObjectIdentifier{2, 5, 4, 97}, stringUTF8},
}

// dnAttributeNames is dnAttributes keyed by the lowercase attribute name, as
// RFC 4514 attribute descriptors are case-insensitive.
var dnAttributeNames = func() map[string]dnAttribute {
	names := make(map[string]dnAttribute, len(dnAttributes))
	for name, attribute := range dnAttributes {
		names[strings.ToLower(name)] = attribute
	}
	return names
}()

// IsEmptyNameDER reports whether der is the DER encoding of an empty X.509
// Name (an empty RDNSequence).  RFC 5280 permits such a subject only when a
// subjectAltName extension is present and critical.
func IsEmptyNameDER(der []byte) bool {
	return len(der) == 2 && der[0] == 0x30 && der[1] == 0x00
}

// ParseSubject converts "CN=Example,O=AnyCA,C=CN" (or the leading-slash form
// "/CN=Example/O=AnyCA/C=CN") to a DER-encoded X.509 Name.  Attribute names
// are case-insensitive, '+' joins several attributes into one RDN, and
// RFC 2253-style backslash escapes are removed; the DER preserves the input
// attribute order and OpenSSL-compatible string types.
func ParseSubject(text string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("the subject must not be empty")
	}
	delimiter := byte(',')
	cursor := text
	if text[0] == '/' {
		delimiter = '/'
		cursor = text[1:]
	}
	if cursor == "" {
		return nil, fmt.Errorf("invalid subject name: %s", text)
	}
	var rdns []asn1.RawValue
	for cursor != "" {
		end := 0
		for end < len(cursor) {
			if cursor[end] == '\\' && end+1 < len(cursor) {
				end += 2
				continue
			}
			if cursor[end] == delimiter {
				break
			}
			end++
		}
		if end == 0 {
			return nil, fmt.Errorf("invalid subject name: %s", text)
		}
		entry, err := parseDNEntry(cursor[:end])
		if err != nil {
			return nil, fmt.Errorf("invalid subject name: %s", text)
		}
		rdns = append(rdns, entry)
		if end == len(cursor) {
			break
		}
		cursor = cursor[end+1:]
		if cursor == "" {
			return nil, fmt.Errorf("invalid subject name: %s", text)
		}
	}
	var content []byte
	for _, rdn := range rdns {
		content = append(content, rdn.FullBytes...)
	}
	der, err := asn1.Marshal(asn1.RawValue{
		Class: 0, Tag: asn1.TagSequence, IsCompound: true, Bytes: content,
	})
	if err != nil {
		return nil, fmt.Errorf("invalid subject name: %s", text)
	}
	return der, nil
}

// parseDNEntry parses one RDN: an attribute or several attributes joined by
// '+' (a multi-valued RDN), returned as one DER SET.
func parseDNEntry(component string) (asn1.RawValue, error) {
	parts := splitDNMultiValue(component)
	if len(parts) == 0 {
		return asn1.RawValue{}, errors.New("empty subject attribute")
	}
	var attributes [][]byte
	for _, part := range parts {
		atv, err := parseDNAttribute(part)
		if err != nil {
			return asn1.RawValue{}, err
		}
		attributes = append(attributes, atv)
	}
	// SET OF values are sorted by their DER encoding.  encoding/asn1 does not
	// sort the raw bytes placed inside a RawValue, so do it here.
	sort.Slice(attributes, func(i, j int) bool {
		return bytes.Compare(attributes[i], attributes[j]) < 0
	})
	var content []byte
	for _, attribute := range attributes {
		content = append(content, attribute...)
	}
	set, err := asn1.Marshal(asn1.RawValue{Class: 0, Tag: asn1.TagSet, IsCompound: true, Bytes: content})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: set}, nil
}

// splitDNMultiValue splits an RDN at unescaped '+' characters.
func splitDNMultiValue(component string) []string {
	var parts []string
	start := 0
	for index := 0; index < len(component); index++ {
		switch component[index] {
		case '\\':
			index++
		case '+':
			parts = append(parts, component[start:index])
			start = index + 1
		}
	}
	return append(parts, component[start:])
}

// parseDNAttribute parses one "type=value" attribute into a DER
// AttributeTypeAndValue.
func parseDNAttribute(component string) ([]byte, error) {
	start := strings.TrimLeft(component, " \t")
	start = trimDNTrailingSpaces(start)
	if start == "" {
		return nil, errors.New("empty subject attribute")
	}
	equals := strings.IndexByte(start, '=')
	if equals < 0 {
		return nil, errors.New("missing '=' in subject attribute")
	}
	typ := strings.TrimRight(start[:equals], " \t")
	value := strings.TrimLeft(start[equals+1:], " \t")
	value = trimDNTrailingSpaces(value)
	if typ == "" || value == "" {
		return nil, errors.New("empty subject attribute name or value")
	}
	attribute, ok := dnAttributeNames[strings.ToLower(typ)]
	if !ok {
		return nil, fmt.Errorf("invalid subject attribute: %s=%s", typ, value)
	}
	unescaped, err := unescapeDNValue(value)
	if err != nil {
		return nil, err
	}
	if unescaped == "" {
		return nil, errors.New("empty subject attribute value")
	}
	if err := validateDNValue(attribute.kind, unescaped); err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}{
		Type:  attribute.oid,
		Value: asn1.RawValue{Class: 0, Tag: int(attribute.kind), Bytes: []byte(unescaped)},
	})
}

// trimDNTrailingSpaces removes unescaped trailing spaces and tabs.  An
// escaped trailing space is part of the value (RFC 4514 requires escaping
// it), so the escape must be preserved for unescapeDNValue.
func trimDNTrailingSpaces(value string) string {
	end := len(value)
	for end > 0 && (value[end-1] == ' ' || value[end-1] == '\t') {
		backslashes := 0
		for index := end - 2; index >= 0 && value[index] == '\\'; index-- {
			backslashes++
		}
		if backslashes%2 == 1 {
			break
		}
		end--
	}
	return value[:end]
}

func unescapeDNValue(value string) (string, error) {
	var builder strings.Builder
	builder.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			builder.WriteByte(value[i])
			continue
		}
		i++
		if i == len(value) {
			return "", errors.New("truncated escape in subject attribute")
		}
		// RFC 4514 represents an arbitrary octet as a backslash followed by
		// two hexadecimal digits.  Anything else is a quoted character.
		if i+1 < len(value) && isHexDigit(value[i]) && isHexDigit(value[i+1]) {
			builder.WriteByte(hexValue(value[i])<<4 | hexValue(value[i+1]))
			i++
			continue
		}
		builder.WriteByte(value[i])
	}
	return builder.String(), nil
}

// validateDNValue checks that an attribute value fits the ASN.1 string type
// chosen for its attribute.  Without this, non-ASCII country names or
// invalid UTF-8 octets from hex escapes would be placed in a PrintableString
// or UTF8String where they cannot be decoded.
func validateDNValue(kind stringType, value string) error {
	switch kind {
	case stringUTF8:
		if !utf8.ValidString(value) {
			return errors.New("subject attribute value is not valid UTF-8")
		}
	case stringPrintable:
		for index := 0; index < len(value); index++ {
			if !isPrintableStringByte(value[index]) {
				return errors.New("subject attribute value is not a PrintableString")
			}
		}
	case stringIA5:
		for index := 0; index < len(value); index++ {
			if value[index] > 0x7f {
				return errors.New("subject attribute value is not an IA5String")
			}
		}
	}
	return nil
}

func isPrintableStringByte(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case ' ', '\'', '(', ')', '+', ',', '-', '.', '/', ':', '=', '?':
		return true
	}
	return false
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexValue(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
