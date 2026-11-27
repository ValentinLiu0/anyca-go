/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/url"
)

// maxAccessURILength bounds a URI placed in a certificate extension.  Real
// AIA, CRL and SAN URIs are far shorter; the limit keeps a configuration
// mistake from producing an oversized certificate.
const maxAccessURILength = 2048

// Policy is one certificate policy, optionally with a CPS URI qualifier.
type Policy struct {
	OID    asn1.ObjectIdentifier
	CPSURI string
}

// NewExtension validates an already encoded extension and copies its OID and
// value, so callers may reuse their buffers.
func NewExtension(oid asn1.ObjectIdentifier, critical bool, value []byte) (pkix.Extension, error) {
	if len(oid) == 0 {
		return pkix.Extension{}, errors.New("invalid extension OID")
	}
	if _, err := asn1.Marshal(oid); err != nil {
		return pkix.Extension{}, fmt.Errorf("invalid extension OID: %w", err)
	}
	return pkix.Extension{
		Id:       append(asn1.ObjectIdentifier(nil), oid...),
		Critical: critical,
		Value:    append([]byte(nil), value...),
	}, nil
}

// SubjectKeyIdentifier returns the non-critical subjectKeyIdentifier
// extension: SHA-1 over the subjectPublicKey BIT STRING contents.
func SubjectKeyIdentifier(publicKey crypto.PublicKey) (pkix.Extension, error) {
	keyID, err := SubjectKeyID(publicKey)
	if err != nil {
		return pkix.Extension{}, err
	}
	value, err := asn1.Marshal(keyID)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: OIDSubjectKeyIdentifier, Value: value}, nil
}

// SubjectKeyID computes the key identifier of a public key.
func SubjectKeyID(publicKey crypto.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("cannot encode the subject public key: %w", err)
	}
	return SubjectKeyIDFromSPKI(spki)
}

// SubjectKeyIDFromSPKI computes the key identifier from a DER-encoded
// SubjectPublicKeyInfo.
func SubjectKeyIDFromSPKI(spki []byte) ([]byte, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(spki, &info)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("cannot parse the subject public key")
	}
	digest := sha1.Sum(info.PublicKey.Bytes)
	return digest[:], nil
}

// AuthorityKeyIdentifier returns the non-critical authorityKeyIdentifier
// extension for an issuer certificate.  It uses the issuer's
// subjectKeyIdentifier when present and otherwise the SHA-1 of its
// subjectPublicKey bits.
func AuthorityKeyIdentifier(issuer *x509.Certificate) (pkix.Extension, error) {
	if issuer == nil {
		return pkix.Extension{}, errors.New("the issuer certificate must be set before the authority key identifier")
	}
	keyID := issuer.SubjectKeyId
	if len(keyID) == 0 {
		computed, err := SubjectKeyID(issuer.PublicKey)
		if err != nil {
			return pkix.Extension{}, err
		}
		keyID = computed
	}
	// AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT
	// OCTET STRING OPTIONAL, ... }
	value, err := asn1.Marshal(struct {
		KeyIdentifier asn1.RawValue
	}{asn1.RawValue{Class: 2, Tag: 0, Bytes: keyID}})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: OIDAuthorityKeyIdentifier, Value: value}, nil
}

// BasicConstraints returns the critical basicConstraints extension.
// pathLength may be nil to omit pathLenConstraint; it requires isCA.
func BasicConstraints(isCA bool, pathLength *uint32) (pkix.Extension, error) {
	if pathLength != nil && !isCA {
		return pkix.Extension{}, errors.New("pathLenConstraint requires cA = true")
	}
	type basicConstraints struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}
	constraints := basicConstraints{IsCA: isCA, MaxPathLen: -1}
	if pathLength != nil {
		constraints.MaxPathLen = int(*pathLength)
	}
	value, err := asn1.Marshal(constraints)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: OIDBasicConstraints, Critical: true, Value: value}, nil
}

// KeyUsageExtension returns the critical keyUsage extension.  The mask must
// be non-empty and contain only defined bits.
func KeyUsageExtension(usage KeyUsage) (pkix.Extension, error) {
	if usage == 0 || usage&^KUMax != 0 {
		return pkix.Extension{}, fmt.Errorf("invalid key usage bits: 0x%x", usage)
	}
	var bytes [2]byte
	bytes[0] = reverseBits(byte(usage))
	bytes[1] = reverseBits(byte(usage >> 8))
	length := 1
	if bytes[1] != 0 {
		length = 2
	}
	value, err := asn1.Marshal(asn1.BitString{
		Bytes:     bytes[:length],
		BitLength: bitLength(bytes[:length]),
	})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: OIDKeyUsage, Critical: true, Value: value}, nil
}

func reverseBits(in byte) byte {
	out := in>>4 | in<<4
	out = out>>2&0x33 | out<<2&0xcc
	out = out>>1&0x55 | out<<1&0xaa
	return out
}

func bitLength(bytes []byte) int {
	length := len(bytes) * 8
	for length > 0 {
		if bytes[(length-1)/8]&(1<<uint(7-(length-1)%8)) != 0 {
			break
		}
		length--
	}
	return length
}

// ExtendedKeyUsage returns the non-critical extendedKeyUsage extension.
func ExtendedKeyUsage(oids []asn1.ObjectIdentifier) (pkix.Extension, error) {
	if len(oids) == 0 {
		return pkix.Extension{}, errors.New("an extended key usage needs at least one OID")
	}
	for _, oid := range oids {
		if len(oid) == 0 {
			return pkix.Extension{}, errors.New("invalid extended key usage OID")
		}
	}
	value, err := asn1.Marshal(oids)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("invalid extended key usage OID: %w", err)
	}
	return pkix.Extension{Id: OIDExtendedKeyUsage, Value: value}, nil
}

// CertificatePolicies returns the non-critical certificatePolicies
// extension.
func CertificatePolicies(policies []Policy) (pkix.Extension, error) {
	if len(policies) == 0 {
		return pkix.Extension{}, errors.New("a certificate policy list needs at least one policy")
	}
	type policyQualifierInfo struct {
		PolicyQualifierID asn1.ObjectIdentifier
		Qualifier         asn1.RawValue
	}
	type policyInformation struct {
		Policy     asn1.ObjectIdentifier
		Qualifiers []policyQualifierInfo `asn1:"optional"`
	}
	encoded := make([]policyInformation, 0, len(policies))
	for _, policy := range policies {
		oid := policy.OID
		if len(oid) == 0 {
			return pkix.Extension{}, errors.New("invalid certificate policy OID")
		}
		info := policyInformation{Policy: oid}
		if policy.CPSURI != "" {
			if err := ValidateAccessURI(policy.CPSURI); err != nil {
				return pkix.Extension{}, fmt.Errorf("invalid certificate policy CPS URI: %w", err)
			}
			info.Qualifiers = []policyQualifierInfo{{
				PolicyQualifierID: OIDPolicyQualifierCPS,
				Qualifier:         asn1.RawValue{Class: 0, Tag: asn1.TagIA5String, Bytes: []byte(policy.CPSURI)},
			}}
		}
		encoded = append(encoded, info)
	}
	value, err := asn1.Marshal(encoded)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("cannot encode certificate policy: %w", err)
	}
	return pkix.Extension{Id: OIDCertificatePolicies, Value: value}, nil
}

// ValidateAccessURI checks that uri can be encoded as a GeneralName
// uniformResourceIdentifier: printable ASCII only (IA5String) and an
// absolute URI with a scheme.  A URI that fails this check would either be
// an invalid IA5String or unusable by a certificate validator.
func ValidateAccessURI(uri string) error {
	if uri == "" {
		return errors.New("the URI is empty")
	}
	if len(uri) > maxAccessURILength {
		return fmt.Errorf("the URI exceeds %d bytes", maxAccessURILength)
	}
	for index := 0; index < len(uri); index++ {
		if uri[index] <= 0x20 || uri[index] >= 0x7f {
			return errors.New("the URI must contain only printable ASCII characters")
		}
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("malformed URI: %w", err)
	}
	if !parsed.IsAbs() || parsed.Scheme == "" {
		return errors.New("the URI must be absolute and include a scheme")
	}
	return nil
}

// ValidateSubjectAltName checks that value is the DER encoding of a
// non-empty GeneralNames sequence with well-formed entries.  URIs inside the
// extension are held to the same rules as AIA and CRL distribution points.
func ValidateSubjectAltName(value []byte) error {
	var names []asn1.RawValue
	rest, err := asn1.Unmarshal(value, &names)
	if err != nil || len(rest) != 0 || len(names) == 0 {
		return errors.New("malformed subjectAltName")
	}
	for _, name := range names {
		if name.Class != asn1.ClassContextSpecific || name.Tag < 0 || name.Tag > 8 {
			return errors.New("invalid subjectAltName entry")
		}
		switch name.Tag {
		case 0, 3, 4, 5: // otherName, x400Address, directoryName, ediPartyName
			if !name.IsCompound {
				return errors.New("invalid constructed subjectAltName entry")
			}
		default: // rfc822Name, dNSName, URI, iPAddress, registeredID
			if name.IsCompound {
				return errors.New("invalid primitive subjectAltName entry")
			}
		}
		switch name.Tag {
		case 0: // otherName
			if err := validateOtherName(name.Bytes); err != nil {
				return fmt.Errorf("invalid subjectAltName otherName: %w", err)
			}
		case 1: // rfc822Name
			if !validateEmailName(name.Bytes) {
				return errors.New("invalid subjectAltName rfc822Name")
			}
		case 2: // dNSName
			if !validatePrintableIA5(name.Bytes) {
				return errors.New("invalid subjectAltName dNSName")
			}
		case 3, 5: // x400Address, ediPartyName
			if err := validateDERElementSequence(name.Bytes); err != nil {
				return fmt.Errorf("invalid subjectAltName entry: %w", err)
			}
		case 4: // directoryName
			if err := validateDirectoryName(name.Bytes); err != nil {
				return fmt.Errorf("invalid subjectAltName directoryName: %w", err)
			}
		case 6: // uniformResourceIdentifier
			if err := ValidateAccessURI(string(name.Bytes)); err != nil {
				return fmt.Errorf("invalid subjectAltName URI: %w", err)
			}
		case 7: // iPAddress
			if len(name.Bytes) != 4 && len(name.Bytes) != 16 {
				return errors.New("invalid subjectAltName IP address")
			}
		case 8: // registeredID
			if err := validateRegisteredID(name.Bytes); err != nil {
				return fmt.Errorf("invalid subjectAltName registeredID: %w", err)
			}
		}
	}
	return nil
}

// validatePrintableIA5 accepts only the printable ASCII characters that are
// valid in IA5-based names.  NUL, control characters, spaces and non-ASCII
// bytes are rejected: different certificate consumers otherwise disagree
// about where such a name ends.
func validatePrintableIA5(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

// validateEmailName checks the IA5 representation of an rfc822Name.  The
// address must have a local part and a domain around a single '@'.
func validateEmailName(value []byte) bool {
	if !validatePrintableIA5(value) {
		return false
	}
	at := -1
	for index, character := range value {
		if character != '@' {
			continue
		}
		if at >= 0 {
			return false
		}
		at = index
	}
	return at > 0 && at < len(value)-1
}

// validateOtherName checks the contents of an otherName GeneralName.  With
// IMPLICIT tagging the [0] tag replaces the OtherName SEQUENCE tag, so the
// contents are the type-id OBJECT IDENTIFIER followed by the [0] EXPLICIT
// value.  Some encoders wrap the SEQUENCE as well; accept that form too.
func validateOtherName(value []byte) error {
	contents := value
	var sequence asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &sequence); err == nil && len(rest) == 0 &&
		sequence.Class == asn1.ClassUniversal && sequence.Tag == asn1.TagSequence &&
		sequence.IsCompound {
		contents = sequence.Bytes
	}
	var typeID asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(contents, &typeID)
	if err != nil || len(typeID) == 0 || len(rest) == 0 {
		return errors.New("malformed OtherName type")
	}
	var explicit asn1.RawValue
	rest, err = asn1.Unmarshal(rest, &explicit)
	if err != nil || len(rest) != 0 || explicit.Class != asn1.ClassContextSpecific ||
		explicit.Tag != 0 || !explicit.IsCompound || len(explicit.Bytes) == 0 {
		return errors.New("malformed OtherName value")
	}
	return nil
}

// validateDERElementSequence checks that value is a non-empty concatenation
// of well-formed DER elements.  x400Address and ediPartyName are implicitly
// tagged SEQUENCE types, so their contents do not repeat the SEQUENCE tag;
// an encoder that includes it is accepted as well.
func validateDERElementSequence(value []byte) error {
	if len(value) == 0 {
		return errors.New("empty value")
	}
	for len(value) > 0 {
		var element asn1.RawValue
		rest, err := asn1.Unmarshal(value, &element)
		if err != nil {
			return errors.New("malformed contents")
		}
		value = rest
	}
	return nil
}

// validateDirectoryName checks that value is a non-empty RDNSequence.
func validateDirectoryName(value []byte) error {
	var sequence pkix.RDNSequence
	rest, err := asn1.Unmarshal(value, &sequence)
	if err != nil || len(rest) != 0 || len(sequence) == 0 {
		return errors.New("malformed Name")
	}
	return nil
}

// validateRegisteredID checks the contents of a registeredID GeneralName,
// which are the contents of an OBJECT IDENTIFIER (the [8] tag is implicit).
func validateRegisteredID(value []byte) error {
	if len(value) == 0 {
		return errors.New("empty registeredID")
	}
	der := make([]byte, 0, len(value)+6)
	der = append(der, 0x06) // OBJECT IDENTIFIER
	der = appendDERLength(der, len(value))
	der = append(der, value...)
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(der, &oid)
	if err != nil || len(rest) != 0 || len(oid) == 0 {
		return errors.New("malformed OID")
	}
	return nil
}

// appendDERLength appends a DER length in short or long form.
func appendDERLength(destination []byte, length int) []byte {
	if length < 0x80 {
		return append(destination, byte(length))
	}
	var buffer [8]byte
	index := len(buffer)
	for value := length; value > 0; value >>= 8 {
		index--
		buffer[index] = byte(value)
	}
	destination = append(destination, 0x80|byte(len(buffer)-index))
	return append(destination, buffer[index:]...)
}

// AuthorityInfoAccess returns the non-critical authorityInfoAccess
// extension.  Issuer URIs come first, then OCSP URIs.  It returns false when
// both lists are empty and no extension should be added.
func AuthorityInfoAccess(issuerURIs, ocspURIs []string) (pkix.Extension, bool, error) {
	if len(issuerURIs) == 0 && len(ocspURIs) == 0 {
		return pkix.Extension{}, false, nil
	}
	type accessDescription struct {
		Method   asn1.ObjectIdentifier
		Location asn1.RawValue
	}
	descriptions := make([]accessDescription, 0, len(issuerURIs)+len(ocspURIs))
	appendURIs := func(method asn1.ObjectIdentifier, uris []string) error {
		for _, uri := range uris {
			if uri == "" {
				return errors.New("an access URI is not set")
			}
			if err := ValidateAccessURI(uri); err != nil {
				return fmt.Errorf("invalid access URI: %w", err)
			}
			descriptions = append(descriptions, accessDescription{
				Method:   method,
				Location: asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(uri)},
			})
		}
		return nil
	}
	if err := appendURIs(OIDAuthorityInfoAccessIssuers, issuerURIs); err != nil {
		return pkix.Extension{}, false, err
	}
	if err := appendURIs(OIDAuthorityInfoAccessOCSP, ocspURIs); err != nil {
		return pkix.Extension{}, false, err
	}
	value, err := asn1.Marshal(descriptions)
	if err != nil {
		return pkix.Extension{}, false, fmt.Errorf("cannot encode authority information access: %w", err)
	}
	return pkix.Extension{Id: OIDAuthorityInfoAccess, Value: value}, true, nil
}

// CRLDistributionPoints returns the non-critical cRLDistributionPoints
// extension as one DistributionPoint with fullName URIs.  It returns false
// when uris is empty.
func CRLDistributionPoints(uris []string) (pkix.Extension, bool, error) {
	if len(uris) == 0 {
		return pkix.Extension{}, false, nil
	}
	type distributionPointName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type distributionPoint struct {
		DistributionPoint distributionPointName `asn1:"optional,tag:0"`
	}
	names := make([]asn1.RawValue, 0, len(uris))
	for _, uri := range uris {
		if uri == "" {
			return pkix.Extension{}, false, errors.New("an access URI is not set")
		}
		if err := ValidateAccessURI(uri); err != nil {
			return pkix.Extension{}, false, fmt.Errorf("invalid CRL distribution point URI: %w", err)
		}
		names = append(names, asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(uri)})
	}
	points := []distributionPoint{{
		DistributionPoint: distributionPointName{FullName: names},
	}}
	value, err := asn1.Marshal(points)
	if err != nil {
		return pkix.Extension{}, false, fmt.Errorf("cannot encode CRL distribution points: %w", err)
	}
	return pkix.Extension{Id: OIDCRLDistributionPoints, Value: value}, true, nil
}

// ParseBasicConstraints decodes a basicConstraints extension value and
// checks the RFC 5280 semantics: pathLenConstraint is unsigned and may only
// appear when cA is true.
func ParseBasicConstraints(value []byte) (present, isCA bool, err error) {
	// asn1.RawValue distinguishes an absent pathLenConstraint from an
	// explicitly encoded value.  With an int field and default:-1 the two are
	// indistinguishable, and a negative value would be accepted.
	type basicConstraints struct {
		IsCA       bool          `asn1:"optional"`
		MaxPathLen asn1.RawValue `asn1:"optional"`
	}
	var constraints basicConstraints
	rest, err := asn1.Unmarshal(value, &constraints)
	if err != nil || len(rest) != 0 {
		return false, false, errors.New("malformed basicConstraints")
	}
	if len(constraints.MaxPathLen.FullBytes) != 0 {
		var pathLength int
		rest, err := asn1.Unmarshal(constraints.MaxPathLen.FullBytes, &pathLength)
		if err != nil || len(rest) != 0 || pathLength < 0 {
			return false, false, errors.New("basicConstraints pathLenConstraint must not be negative")
		}
		if !constraints.IsCA {
			return false, false, errors.New("basicConstraints pathLenConstraint requires cA = true")
		}
	}
	return true, constraints.IsCA, nil
}
