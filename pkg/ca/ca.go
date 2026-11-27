/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package ca holds the CA runtime object: the CA certificate, the optional
// OCSP signing certificate, the issuer data used to match OCSP CertIDs, and
// the authorization rules from RFC 6960.
package ca

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// CA is a loaded certificate authority.  The zero value is not usable; call
// Load.
type CA struct {
	Name string

	certificate       *x509.Certificate
	certificateDER    []byte
	signerCertificate *x509.Certificate
	signerDER         []byte

	issuerName []byte
	issuerKey  []byte

	issuerNameSHA1   []byte
	issuerKeySHA1    []byte
	issuerNameSHA256 []byte
	issuerKeySHA256  []byte
	spkiSHA256       [sha256.Size]byte
}

// Load parses and validates a DER-encoded CA certificate and an optional
// DER-encoded OCSP signing certificate.  name is used only in diagnostics.
// An unauthorized or expired signing certificate does not prevent the CA from
// loading: OCSPSignerAuthorized reports that condition, and CRL publication
// remains available.
func Load(caDER, signerDER []byte, name string) (*CA, error) {
	label := diagnosticName(name)
	if len(caDER) == 0 {
		return nil, errors.New("CA certificate is not set")
	}
	certificate, err := parseOneCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("cannot parse CA certificate: %w", err)
	}
	var signer *x509.Certificate
	if len(signerDER) != 0 {
		signer, err = parseOneCertificate(signerDER)
		if err != nil {
			return nil, fmt.Errorf("cannot parse OCSP signing certificate: %w", err)
		}
	}
	if !x509util.IsCACertificate(certificate) {
		return nil, fmt.Errorf("certificate for CA %s is not a CA certificate", label)
	}
	if !hasCriticalExtension(certificate, x509util.OIDBasicConstraints) {
		return nil, fmt.Errorf("CA certificate for %s has no critical basicConstraints", label)
	}
	if !crlSignAllowed(certificate) {
		return nil, fmt.Errorf("CA certificate for %s does not permit CRL signing (cRLSign)", label)
	}
	if !selfIssuedSignatureOK(certificate) {
		return nil, fmt.Errorf("CA certificate for %s failed signature verification", label)
	}
	if !validNow(certificate) {
		return nil, fmt.Errorf("certificate for CA %s is not currently valid", label)
	}

	result, err := buildCA(name, certificate, caDER, signer, signerDER)
	if err != nil {
		return nil, fmt.Errorf("failed to initialise CA %s: %w", label, err)
	}
	return result, nil
}

// ParseIdentity parses a DER-encoded CA certificate for identity-only use.
// Unlike Load it does not require a currently valid CA certificate or the
// cRLSign/keyUsage constraints, so administrative commands can still resolve
// store records for an expired or restricted CA certificate.  Signing
// operations must use Load.
func ParseIdentity(caDER []byte, name string) (*CA, error) {
	if len(caDER) == 0 {
		return nil, errors.New("CA certificate is not set")
	}
	certificate, err := parseOneCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("cannot parse CA certificate: %w", err)
	}
	result, err := buildCA(name, certificate, caDER, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to initialise CA %s: %w", diagnosticName(name), err)
	}
	return result, nil
}

func buildCA(name string, certificate *x509.Certificate, caDER []byte,
	signer *x509.Certificate, signerDER []byte) (*CA, error) {
	result := &CA{
		Name:              name,
		certificate:       certificate,
		certificateDER:    append([]byte(nil), caDER...),
		signerCertificate: signer,
		signerDER:         append([]byte(nil), signerDER...),
		issuerName:        append([]byte(nil), certificate.RawSubject...),
	}
	if err := result.loadIssuerKey(); err != nil {
		return nil, err
	}
	result.spkiSHA256 = sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	nameSHA1 := sha1.Sum(result.issuerName)
	keySHA1 := sha1.Sum(result.issuerKey)
	nameSHA256 := sha256.Sum256(result.issuerName)
	keySHA256 := sha256.Sum256(result.issuerKey)
	result.issuerNameSHA1 = nameSHA1[:]
	result.issuerKeySHA1 = keySHA1[:]
	result.issuerNameSHA256 = nameSHA256[:]
	result.issuerKeySHA256 = keySHA256[:]
	return result, nil
}

func diagnosticName(name string) string {
	if name == "" {
		return "<unnamed>"
	}
	return name
}

func parseOneCertificate(der []byte) (*x509.Certificate, error) {
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return certificate, nil
}

func (ca *CA) loadIssuerKey() error {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(ca.certificate.RawSubjectPublicKeyInfo, &info)
	if err != nil || len(rest) != 0 {
		return errors.New("cannot parse the CA public key")
	}
	ca.issuerKey = append([]byte(nil), info.PublicKey.Bytes...)
	if len(ca.issuerKey) == 0 {
		return errors.New("the CA public key is empty")
	}
	return nil
}

func validNow(certificate *x509.Certificate) bool {
	now := time.Now()
	return !now.Before(certificate.NotBefore) && !now.After(certificate.NotAfter)
}

func hasCriticalExtension(certificate *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(oid) {
			return extension.Critical
		}
	}
	return false
}

func hasExtension(certificate *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(oid) {
			return true
		}
	}
	return false
}

func crlSignAllowed(certificate *x509.Certificate) bool {
	if !hasExtension(certificate, x509util.OIDKeyUsage) {
		return true
	}
	return certificate.KeyUsage&x509.KeyUsageCRLSign != 0
}

func selfIssuedSignatureOK(certificate *x509.Certificate) bool {
	if !bytes.Equal(certificate.RawSubject, certificate.RawIssuer) {
		return true
	}
	if err := certificate.CheckSignature(certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate, certificate.Signature); err == nil {
		return true
	}
	// A cross-signed certificate carries the same subject and issuer names
	// but is signed by a predecessor key.  Its authority key identifier
	// names a different key than the subject key identifier, so the
	// self-signature cannot be verified without the predecessor certificate.
	return len(certificate.AuthorityKeyId) != 0 &&
		len(certificate.SubjectKeyId) != 0 &&
		!bytes.Equal(certificate.AuthorityKeyId, certificate.SubjectKeyId)
}

// Certificate returns the parsed CA certificate.
func (ca *CA) Certificate() *x509.Certificate {
	if ca == nil {
		return nil
	}
	return ca.certificate
}

// CertificateDER returns the DER encoding of the CA certificate.
func (ca *CA) CertificateDER() []byte {
	if ca == nil {
		return nil
	}
	return append([]byte(nil), ca.certificateDER...)
}

// SignerCertificate returns the parsed OCSP signing certificate, if any.
func (ca *CA) SignerCertificate() *x509.Certificate {
	if ca == nil {
		return nil
	}
	return ca.signerCertificate
}

// SignerCertificateDER returns the DER encoding of the OCSP signing
// certificate, if any.
func (ca *CA) SignerCertificateDER() []byte {
	if ca == nil {
		return nil
	}
	return append([]byte(nil), ca.signerDER...)
}

// IssuerName returns the DER encoding of the CA subject name, which is what
// OCSP issuerNameHash hashes.
func (ca *CA) IssuerName() []byte {
	if ca == nil {
		return nil
	}
	return append([]byte(nil), ca.issuerName...)
}

// IssuerKey returns the subjectPublicKey BIT STRING contents, which is what
// OCSP issuerKeyHash hashes.
func (ca *CA) IssuerKey() []byte {
	if ca == nil {
		return nil
	}
	return append([]byte(nil), ca.issuerKey...)
}

// SPKIHash returns the SHA-256 of the CA certificate's DER
// SubjectPublicKeyInfo, the store identity key.
func (ca *CA) SPKIHash() [sha256.Size]byte {
	if ca == nil {
		return [sha256.Size]byte{}
	}
	return ca.spkiSHA256
}

// SPKIHash computes the SHA-256 of a certificate's DER
// SubjectPublicKeyInfo.
func SPKIHash(certificate *x509.Certificate) [sha256.Size]byte {
	return sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
}

// IsIssuerOf reports whether the CA issued certificate: the issuer name
// matches the CA subject and the CA public key verifies the signature.
func (ca *CA) IsIssuerOf(certificate *x509.Certificate) bool {
	if ca == nil || ca.certificate == nil || certificate == nil {
		return false
	}
	if !bytes.Equal(certificate.RawIssuer, ca.certificate.RawSubject) {
		return false
	}
	return ca.certificate.CheckSignature(certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate, certificate.Signature) == nil
}

// IssuerMatches reports whether an OCSP CertID identifies this CA.  Both the
// issuer name hash and the issuer key hash must match.
func (ca *CA) IssuerMatches(hash crypto.Hash, nameHash, keyHash []byte) bool {
	if ca == nil || hash == 0 || !hash.Available() || len(keyHash) == 0 {
		return false
	}
	expectedName, expectedKey := ca.issuerHashes(hash)
	return bytes.Equal(nameHash, expectedName) && bytes.Equal(keyHash, expectedKey)
}

// IssuerNameMatches reports whether an OCSP CertID issuer name hash matches
// this CA, ignoring the key hash.  It supports clients that omit
// issuerKeyHash from their CertID.
func (ca *CA) IssuerNameMatches(hash crypto.Hash, nameHash []byte) bool {
	if ca == nil || hash == 0 || !hash.Available() || len(nameHash) == 0 {
		return false
	}
	expectedName, _ := ca.issuerHashes(hash)
	return bytes.Equal(nameHash, expectedName)
}

// issuerHashes returns the expected issuerNameHash and issuerKeyHash for the
// given digest.
func (ca *CA) issuerHashes(hash crypto.Hash) (nameHash, keyHash []byte) {
	switch hash {
	case crypto.SHA1:
		return ca.issuerNameSHA1, ca.issuerKeySHA1
	case crypto.SHA256:
		return ca.issuerNameSHA256, ca.issuerKeySHA256
	default:
		nameHasher := hash.New()
		nameHasher.Write(ca.issuerName)
		keyHasher := hash.New()
		keyHasher.Write(ca.issuerKey)
		return nameHasher.Sum(nil), keyHasher.Sum(nil)
	}
}

// OCSPSignerAuthorized reports whether the configured OCSP signing
// certificate may sign responses for this CA (RFC 6960 section 4.2.2.2).
func (ca *CA) OCSPSignerAuthorized() bool {
	if ca == nil || ca.certificate == nil || ca.signerCertificate == nil {
		return false
	}
	if !validNow(ca.signerCertificate) {
		return false
	}
	if bytes.Equal(ca.certificateDER, ca.signerDER) {
		// RFC 6960 lets the CA itself sign responses without the
		// OCSPSigning EKU, but a keyUsage extension still applies.
		if !hasExtension(ca.signerCertificate, x509util.OIDKeyUsage) {
			return true
		}
		return ca.signerCertificate.KeyUsage&x509.KeyUsageDigitalSignature != 0
	}
	if !ca.IsIssuerOf(ca.signerCertificate) {
		return false
	}
	if !hasEKU(ca.signerCertificate, x509util.OIDOCSPSigning) {
		return false
	}
	if !hasExtension(ca.signerCertificate, x509util.OIDKeyUsage) {
		return true
	}
	return ca.signerCertificate.KeyUsage&x509.KeyUsageDigitalSignature != 0
}

func hasEKU(certificate *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, usage := range certificate.ExtKeyUsage {
		if usage == x509.ExtKeyUsageOCSPSigning {
			return true
		}
	}
	for _, other := range certificate.UnknownExtKeyUsage {
		if other.Equal(oid) {
			return true
		}
	}
	// A certificate with the OCSPSigning OID is always mapped by
	// crypto/x509; this fallback keeps the check explicit for custom
	// parsers.
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(x509util.OIDExtendedKeyUsage) {
			continue
		}
		var oids []asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(extension.Value, &oids); err == nil && len(rest) == 0 {
			for _, candidate := range oids {
				if candidate.Equal(oid) {
					return true
				}
			}
		}
	}
	return false
}

// NameIsValid reports whether name is safe as one file or directory
// component.
func NameIsValid(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c == '/' || c == '\\' || c == ':':
			return false
		case c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*':
			// Windows forbids these in a path component.  Reject them on
			// every platform so a store created on Unix remains usable when
			// it is opened on Windows.
			return false
		case c < 0x20 || c == 0x7f:
			return false
		}
	}
	if runtime.GOOS == "windows" && windowsReservedName(name) {
		return false
	}
	return true
}

// windowsReservedName reports whether name cannot be used as a Win32 file
// name: a reserved device name (with or without an extension), a name with a
// trailing dot or space that Win32 path handling would strip, or a name that
// is empty after that normalization.
func windowsReservedName(name string) bool {
	trimmed := strings.TrimRight(name, " .")
	if trimmed == "" || trimmed != name {
		return true
	}
	base := name
	if index := strings.IndexByte(base, '.'); index >= 0 {
		base = base[:index]
	}
	upper := strings.ToUpper(base)
	switch upper {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) {
		return upper[3] >= '1' && upper[3] <= '9'
	}
	return false
}

// MaxEndpointLength is the maximum accepted OCSP responder endpoint length
// in bytes.  The HTTP router uses the same limit.
const MaxEndpointLength = 128

// EndpointIsValid reports whether endpoint is usable as an OCSP responder
// endpoint (the <endpoint> in /ocsp/<endpoint>).
func EndpointIsValid(endpoint string) bool {
	if endpoint == "" || len(endpoint) >= MaxEndpointLength {
		return false
	}
	for i := 0; i < len(endpoint); i++ {
		c := endpoint[i]
		if c == '/' || c == '?' || c == '#' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// CertificateSerial returns the certificate serial as canonical big-endian
// bytes.  Zero is one 0x00 byte.
func CertificateSerial(certificate *x509.Certificate) []byte {
	if certificate == nil || certificate.SerialNumber == nil ||
		certificate.SerialNumber.Sign() == 0 {
		return []byte{0}
	}
	return certificate.SerialNumber.Bytes()
}

// CertificateNotAfter returns the certificate notAfter as Unix seconds.
func CertificateNotAfter(certificate *x509.Certificate) int64 {
	if certificate == nil {
		return 0
	}
	return certificate.NotAfter.Unix()
}
