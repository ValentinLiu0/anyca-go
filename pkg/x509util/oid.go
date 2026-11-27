/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

// Object identifiers used by X.509 certificates, CRLs and OCSP.
var (
	OIDCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	OIDCountryName        = asn1.ObjectIdentifier{2, 5, 4, 6}
	OIDLocalityName       = asn1.ObjectIdentifier{2, 5, 4, 7}
	OIDStateOrProvince    = asn1.ObjectIdentifier{2, 5, 4, 8}
	OIDStreetAddress      = asn1.ObjectIdentifier{2, 5, 4, 9}
	OIDOrganizationName   = asn1.ObjectIdentifier{2, 5, 4, 10}
	OIDOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	OIDSerialNumber       = asn1.ObjectIdentifier{2, 5, 4, 5}
	OIDDomainComponent    = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	OIDUserID             = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	OIDEmailAddress       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

	OIDSubjectKeyIdentifier   = asn1.ObjectIdentifier{2, 5, 29, 14}
	OIDKeyUsage               = asn1.ObjectIdentifier{2, 5, 29, 15}
	OIDSubjectAltName         = asn1.ObjectIdentifier{2, 5, 29, 17}
	OIDBasicConstraints       = asn1.ObjectIdentifier{2, 5, 29, 19}
	OIDCRLNumber              = asn1.ObjectIdentifier{2, 5, 29, 20}
	OIDReasonCode             = asn1.ObjectIdentifier{2, 5, 29, 21}
	OIDAuthorityKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 35}
	OIDExtendedKeyUsage       = asn1.ObjectIdentifier{2, 5, 29, 37}
	OIDCertificatePolicies    = asn1.ObjectIdentifier{2, 5, 29, 32}
	OIDCRLDistributionPoints  = asn1.ObjectIdentifier{2, 5, 29, 31}
	OIDAuthorityInfoAccess    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	OIDOCSPSigning            = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	OIDAnyExtendedKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37, 0}

	OIDAuthorityInfoAccessOCSP    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}
	OIDAuthorityInfoAccessIssuers = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
	OIDPolicyQualifierCPS         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 1}

	OIDMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	OIDMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	OIDMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// namedOIDs are the textual object identifier names accepted by the
// configuration and command line, matching the usual OpenSSL spellings.
var namedOIDs = map[string]asn1.ObjectIdentifier{
	"serverAuth":             {1, 3, 6, 1, 5, 5, 7, 3, 1},
	"clientAuth":             {1, 3, 6, 1, 5, 5, 7, 3, 2},
	"codeSigning":            {1, 3, 6, 1, 5, 5, 7, 3, 3},
	"emailProtection":        {1, 3, 6, 1, 5, 5, 7, 3, 4},
	"timeStamping":           {1, 3, 6, 1, 5, 5, 7, 3, 8},
	"OCSPSigning":            {1, 3, 6, 1, 5, 5, 7, 3, 9},
	"anyExtendedKeyUsage":    {2, 5, 29, 37, 0},
	"id-kp-serverAuth":       {1, 3, 6, 1, 5, 5, 7, 3, 1},
	"id-kp-clientAuth":       {1, 3, 6, 1, 5, 5, 7, 3, 2},
	"id-kp-codeSigning":      {1, 3, 6, 1, 5, 5, 7, 3, 3},
	"id-kp-emailProtection":  {1, 3, 6, 1, 5, 5, 7, 3, 4},
	"id-kp-timeStamping":     {1, 3, 6, 1, 5, 5, 7, 3, 8},
	"id-kp-OCSPSigning":      {1, 3, 6, 1, 5, 5, 7, 3, 9},
	"anyExtendedKeyUsageOID": {2, 5, 29, 37, 0},
}

// ParseOID parses a numeric OID or a name accepted by OpenSSL tooling.
func ParseOID(text string) (asn1.ObjectIdentifier, error) {
	if text == "" {
		return nil, errors.New("empty object identifier")
	}
	if oid, ok := namedOIDs[text]; ok {
		return append(asn1.ObjectIdentifier(nil), oid...), nil
	}
	if !strings.Contains(text, ".") {
		return nil, fmt.Errorf("unknown object identifier: %s", text)
	}
	parts := strings.Split(text, ".")
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return nil, fmt.Errorf("invalid object identifier: %s", text)
		}
		value := 0
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return nil, fmt.Errorf("invalid object identifier: %s", text)
			}
			if value > (int(^uint(0)>>1)-int(part[j]-'0'))/10 {
				return nil, fmt.Errorf("invalid object identifier: %s", text)
			}
			value = value*10 + int(part[j]-'0')
		}
		oid[i] = value
	}
	if len(oid) < 2 || oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
		return nil, fmt.Errorf("invalid object identifier: %s", text)
	}
	if _, err := asn1.Marshal(oid); err != nil {
		return nil, fmt.Errorf("invalid object identifier: %s", text)
	}
	return oid, nil
}

// Signature algorithm and digest object identifiers.
var (
	OIDSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	OIDSHA224 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
	OIDSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	OIDSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	OIDSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	OIDSHA512_224 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 5}
	OIDSHA512_256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 6}

	OIDRSASHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	OIDRSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	OIDRSASHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	OIDRSASHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}

	OIDRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	OIDMGF1      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}

	OIDECDSASHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	OIDECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	OIDECDSASHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	OIDECDSASHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}

	OIDEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
)
