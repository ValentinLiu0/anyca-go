/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package cert builds X.509 certificates and parses PKCS #10 requests.
package cert

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math"
	"math/big"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

const (
	// DefaultValidityDays is the certificate lifetime used when no
	// validity is requested.
	DefaultValidityDays uint32 = 3650
	// MaxValidityDays is the longest accepted certificate lifetime.
	MaxValidityDays uint32 = 365000
	secondsPerDay          = int64(86400)
)

// Builder assembles an X.509 v3 certificate.  Its method set mirrors
// AnyCA's C certificate builder: configure names, key, validity and
// extensions, then call Create.
type Builder struct {
	subjectDER []byte
	publicKey  crypto.PublicKey

	issuerDER         []byte
	issuerCertificate *x509.Certificate

	serial       []byte
	notBefore    int64
	validityDays uint32
	notAfter     int64

	extensions []pkix.Extension
	isCA       bool
}

// NewBuilder returns an empty builder.
func NewBuilder() *Builder {
	return &Builder{}
}

// SetSubject parses and sets the subject distinguished name.
func (b *Builder) SetSubject(subject string) error {
	der, err := x509util.ParseSubject(subject)
	if err != nil {
		return err
	}
	b.subjectDER = der
	return nil
}

// SetSubjectDER sets the subject from a DER-encoded X.509 Name, preserving
// its attribute types and string encodings.
func (b *Builder) SetSubjectDER(der []byte) error {
	if err := checkNameDER(der); err != nil {
		return err
	}
	b.subjectDER = append([]byte(nil), der...)
	return nil
}

// SubjectDER returns the configured subject name.
func (b *Builder) SubjectDER() []byte { return append([]byte(nil), b.subjectDER...) }

// SetIssuer sets an issuer name without an issuer certificate.  The issuer
// defaults to the subject when unset.
func (b *Builder) SetIssuer(issuer string) error {
	der, err := x509util.ParseSubject(issuer)
	if err != nil {
		return err
	}
	b.issuerDER = der
	b.issuerCertificate = nil
	return nil
}

// SetIssuerCertificate sets the issuer name and certificate from a
// DER-encoded CA certificate.
func (b *Builder) SetIssuerCertificate(der []byte) error {
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("cannot parse the issuer certificate: %w", err)
	}
	if !x509util.IsCACertificate(certificate) {
		return errors.New("the issuer certificate is not a CA")
	}
	b.issuerDER = append([]byte(nil), certificate.RawSubject...)
	b.issuerCertificate = certificate
	return nil
}

// IssuerCertificate returns the configured issuer certificate, if any.
func (b *Builder) IssuerCertificate() *x509.Certificate { return b.issuerCertificate }

// SetPublicKey sets the subject public key.
func (b *Builder) SetPublicKey(publicKey crypto.PublicKey) error {
	if !x509util.SupportedPublicKey(publicKey) {
		return errors.New("unsupported subject public key type")
	}
	b.publicKey = publicKey
	return nil
}

// SetPublicKeyDER sets the subject public key from a DER-encoded
// SubjectPublicKeyInfo.
func (b *Builder) SetPublicKeyDER(der []byte) error {
	publicKey, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("cannot parse the subject public key: %w", err)
	}
	if !x509util.SupportedPublicKey(publicKey) {
		return errors.New("unsupported subject public key type")
	}
	b.publicKey = publicKey
	return nil
}

// SetSerial sets the serial number.  An empty serial restores the random
// default.
func (b *Builder) SetSerial(serial []byte) error {
	if len(serial) == 0 {
		b.serial = nil
		return nil
	}
	if err := x509util.ValidateSerial(serial); err != nil {
		return err
	}
	b.serial = append([]byte(nil), serial...)
	return nil
}

// ResolveValidity applies the certificate validity policy shared by the
// builder and the CLI.  notAfter, when non-zero, is an exact expiry and must
// fit inside issuer.  Otherwise validityDays selects the lifetime: zero uses
// DefaultValidityDays, which is clamped to the issuer's remaining validity,
// while an explicit lifetime must fit inside it.  issuer may be nil for a
// self-signed certificate.  The returned times are Unix seconds.
func ResolveValidity(issuer *x509.Certificate, notBefore int64,
	validityDays uint32, notAfter int64) (int64, int64, error) {
	start := notBefore
	if start == 0 {
		start = time.Now().Unix()
	}
	if notAfter != 0 {
		if notAfter <= start {
			return 0, 0, errors.New("the certificate validity period is empty")
		}
		maxIncrement := int64(MaxValidityDays) * secondsPerDay
		if start > math.MaxInt64-maxIncrement || notAfter > start+maxIncrement {
			return 0, 0, errors.New("invalid certificate validity period")
		}
		if issuer != nil {
			if start < issuer.NotBefore.Unix() || notAfter > issuer.NotAfter.Unix() {
				return 0, 0, errors.New("the certificate validity is not within the issuer certificate validity")
			}
		}
		return start, notAfter, nil
	}
	days := validityDays
	if days == 0 {
		days = DefaultValidityDays
	}
	if days > MaxValidityDays {
		return 0, 0, errors.New("invalid certificate validity period")
	}
	increment := int64(days) * secondsPerDay
	if start > math.MaxInt64-increment {
		return 0, 0, errors.New("invalid certificate validity period")
	}
	end := start + increment
	if issuer != nil {
		issuerNotBefore := issuer.NotBefore.Unix()
		issuerNotAfter := issuer.NotAfter.Unix()
		if validityDays == 0 {
			// The default lifetime adapts to the issuer's remaining validity,
			// so omitting --days never requests a period beyond the CA.
			if start < issuerNotBefore {
				start = issuerNotBefore
			}
			if end > issuerNotAfter {
				end = issuerNotAfter
			}
		}
		if start < issuerNotBefore || end > issuerNotAfter {
			return 0, 0, errors.New("the certificate validity is not within the issuer certificate validity")
		}
		if end <= start {
			return 0, 0, errors.New("the certificate validity period is empty within the issuer certificate validity")
		}
	} else if end <= start {
		return 0, 0, errors.New("the certificate validity period is empty")
	}
	return start, end, nil
}

// SetValidity sets notBefore (Unix seconds, zero selects now) and the number
// of days (zero selects the default).
func (b *Builder) SetValidity(notBefore int64, validityDays uint32) error {
	if _, _, err := ResolveValidity(nil, notBefore, validityDays, 0); err != nil {
		return err
	}
	b.notBefore = notBefore
	b.validityDays = validityDays
	b.notAfter = 0
	return nil
}

// SetValidityRange sets an exact validity range as Unix seconds.  notBefore
// zero selects the current time.  Unlike SetValidity, the range is not
// adjusted to the issuer: Create rejects a range outside the issuer's
// validity.  This is used when reissuing a certificate whose expiry must be
// preserved exactly instead of being rounded to whole days.
func (b *Builder) SetValidityRange(notBefore, notAfter int64) error {
	if notBefore < 0 || notAfter <= 0 {
		return errors.New("invalid certificate validity period")
	}
	if notBefore != 0 && notAfter <= notBefore {
		return errors.New("the certificate validity period is empty")
	}
	b.notBefore = notBefore
	b.validityDays = 0
	b.notAfter = notAfter
	return nil
}

// AddExtension appends an already encoded extension.
func (b *Builder) AddExtension(oid asn1.ObjectIdentifier, critical bool, value []byte) error {
	if len(oid) == 0 {
		return errors.New("invalid certificate extension OID")
	}
	extension, err := x509util.NewExtension(oid, critical, value)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddSubjectKeyIdentifier adds the non-critical subjectKeyIdentifier
// extension from the subject public key.
func (b *Builder) AddSubjectKeyIdentifier() error {
	if b.publicKey == nil {
		return errors.New("the subject public key must be set before the subject key identifier")
	}
	extension, err := x509util.SubjectKeyIdentifier(b.publicKey)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddAuthorityKeyIdentifier adds the non-critical authorityKeyIdentifier
// extension from the issuer certificate.
func (b *Builder) AddAuthorityKeyIdentifier() error {
	if b.issuerCertificate == nil {
		return errors.New("the issuer certificate must be set before the authority key identifier")
	}
	extension, err := x509util.AuthorityKeyIdentifier(b.issuerCertificate)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddBasicConstraints adds the critical basicConstraints extension.
// pathLength may be nil.
func (b *Builder) AddBasicConstraints(isCA bool, pathLength *uint32) error {
	extension, err := x509util.BasicConstraints(isCA, pathLength)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	b.isCA = isCA
	return nil
}

// AddKeyUsage adds the critical keyUsage extension.
func (b *Builder) AddKeyUsage(usage x509util.KeyUsage) error {
	extension, err := x509util.KeyUsageExtension(usage)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddExtendedKeyUsage adds the non-critical extendedKeyUsage extension.
func (b *Builder) AddExtendedKeyUsage(oids []asn1.ObjectIdentifier) error {
	extension, err := x509util.ExtendedKeyUsage(oids)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddCertificatePolicies adds the non-critical certificatePolicies
// extension.
func (b *Builder) AddCertificatePolicies(policies []x509util.Policy) error {
	extension, err := x509util.CertificatePolicies(policies)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddAuthorityInfoAccess adds the non-critical authorityInfoAccess extension
// when at least one URI is supplied.
func (b *Builder) AddAuthorityInfoAccess(issuerURIs, ocspURIs []string) error {
	extension, present, err := x509util.AuthorityInfoAccess(issuerURIs, ocspURIs)
	if err != nil || !present {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddCRLDistributionPoints adds the non-critical cRLDistributionPoints
// extension when at least one URI is supplied.
func (b *Builder) AddCRLDistributionPoints(uris []string) error {
	extension, present, err := x509util.CRLDistributionPoints(uris)
	if err != nil || !present {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// Extensions returns the configured extensions.
func (b *Builder) Extensions() []pkix.Extension {
	extensions := make([]pkix.Extension, len(b.extensions))
	for i := range b.extensions {
		extensions[i] = b.extensions[i]
		extensions[i].Id = append(asn1.ObjectIdentifier(nil), b.extensions[i].Id...)
		extensions[i].Value = append([]byte(nil), b.extensions[i].Value...)
	}
	return extensions
}

// Create signs and encodes the certificate.  The digest is ignored for
// ML-DSA signers.  The result is re-parsed and its signature checked against
// the issuer certificate, or against itself when no issuer certificate was
// set.
func (b *Builder) Create(signer crypto.Signer, digest x509util.Digest) ([]byte, error) {
	if signer == nil || signer.Public() == nil {
		return nil, errors.New("missing certificate signing key")
	}
	if len(b.subjectDER) == 0 {
		return nil, errors.New("the certificate subject is not set")
	}
	if b.publicKey == nil {
		return nil, errors.New("the certificate public key is not set")
	}
	if !digest.Supported() {
		return nil, errors.New("unsupported signature digest")
	}

	start, end, err := ResolveValidity(b.issuerCertificate, b.notBefore, b.validityDays, b.notAfter)
	if err != nil {
		return nil, err
	}
	notBefore := time.Unix(start, 0).UTC()
	notAfter := time.Unix(end, 0).UTC()

	isCA := b.isCA
	basicPresent := false
	sanPresent := false
	sanCritical := false
	for _, extension := range b.extensions {
		switch {
		case extension.Id.Equal(x509util.OIDBasicConstraints):
			if basicPresent {
				return nil, errors.New("duplicate basicConstraints extension")
			}
			basicPresent = true
			// A caller may supply basicConstraints as a raw extension
			// instead of using AddBasicConstraints, so derive the CA flag
			// from the encoded extension.
			_, ca, err := x509util.ParseBasicConstraints(extension.Value)
			if err != nil {
				return nil, fmt.Errorf("invalid basicConstraints extension: %w", err)
			}
			isCA = ca
		case extension.Id.Equal(x509util.OIDSubjectAltName):
			if sanPresent {
				return nil, errors.New("duplicate subjectAltName extension")
			}
			sanPresent = true
			sanCritical = extension.Critical
			if err := x509util.ValidateSubjectAltName(extension.Value); err != nil {
				return nil, fmt.Errorf("invalid subjectAltName extension: %w", err)
			}
		}
	}
	// RFC 5280 section 4.2.1.6: an empty subject requires a subjectAltName,
	// and that extension must be critical.
	if x509util.IsEmptyNameDER(b.subjectDER) {
		if !sanPresent {
			return nil, errors.New("a certificate with an empty subject requires a subjectAltName extension")
		}
		if !sanCritical {
			return nil, errors.New("a certificate with an empty subject requires a critical subjectAltName extension")
		}
	}
	// A CA certificate that carries a keyUsage extension must permit
	// certificate signing; conversely, keyCertSign is meaningless without
	// basicConstraints cA = true.  Enforce both here so no caller can
	// produce an inconsistent CA.
	for _, extension := range b.extensions {
		if !extension.Id.Equal(x509util.OIDKeyUsage) {
			continue
		}
		var usage asn1.BitString
		if rest, err := asn1.Unmarshal(extension.Value, &usage); err != nil || len(rest) != 0 {
			return nil, errors.New("invalid keyUsage extension")
		}
		if isCA && usage.At(5) == 0 {
			return nil, errors.New("a CA certificate must permit certificate signing (keyCertSign)")
		}
		if !isCA && usage.At(5) != 0 {
			return nil, errors.New("keyCertSign requires basicConstraints cA = true")
		}
		break
	}

	serial := b.serial
	if len(serial) == 0 {
		generated, err := x509util.RandomSerial()
		if err != nil {
			return nil, err
		}
		serial = generated
	}
	if err := x509util.ValidateSerial(serial); err != nil {
		return nil, err
	}

	signatureAlgorithm, err := digest.SignatureAlgorithm(signer.Public())
	if err != nil {
		return nil, err
	}

	issuerDER := b.issuerDER
	if len(issuerDER) == 0 {
		issuerDER = b.subjectDER
	}
	template := &x509.Certificate{
		SerialNumber:       new(big.Int).SetBytes(serial),
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		SignatureAlgorithm: signatureAlgorithm,
		RawSubject:         b.subjectDER,
		ExtraExtensions:    b.extensions,
	}
	parent := &x509.Certificate{
		RawSubject: issuerDER,
		PublicKey:  signer.Public(),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, b.publicKey, signer)
	if err != nil {
		return nil, fmt.Errorf("cannot create the certificate: %w", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("cannot parse the generated certificate: %w", err)
	}
	if !bytes.Equal(certificate.RawIssuer, issuerDER) {
		return nil, errors.New("the generated certificate has an unexpected issuer")
	}
	if b.issuerCertificate != nil {
		if err := verifyIssuedBy(certificate, b.issuerCertificate, isCA); err != nil {
			return nil, err
		}
	} else if err := certificate.CheckSignature(certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate, certificate.Signature); err != nil {
		return nil, fmt.Errorf("the generated certificate failed signature verification: %w", err)
	}
	return der, nil
}

func checkNameDER(der []byte) error {
	if len(der) == 0 {
		return errors.New("the subject must not be empty")
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil || len(rest) != 0 || raw.Class != 0 || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		return errors.New("invalid subject name")
	}
	return nil
}

func certificateHasExtension(certificate *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(oid) {
			return true
		}
	}
	return false
}

func verifyIssuedBy(certificate, issuer *x509.Certificate, isCA bool) error {
	now := time.Now()
	if now.Before(issuer.NotBefore) || now.After(issuer.NotAfter) {
		return errors.New("the issuer certificate is not currently valid")
	}
	// RFC 5280 section 4.2.1.3: when the issuer carries a keyUsage
	// extension, certificate signing requires keyCertSign.  The CA may load
	// with a CRL-signing-only key (CA.Load checks cRLSign), so issuing a
	// certificate from it must be rejected here.
	if certificateHasExtension(issuer, x509util.OIDKeyUsage) &&
		issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the issuer certificate does not permit certificate signing (keyCertSign)")
	}
	if isCA && issuer.BasicConstraintsValid && issuer.MaxPathLen == 0 {
		return errors.New("the issuer pathLenConstraint does not allow a subordinate CA")
	}
	if !bytes.Equal(certificate.RawIssuer, issuer.RawSubject) {
		return errors.New("the generated certificate issuer does not match the issuer certificate")
	}
	if err := issuer.CheckSignature(certificate.SignatureAlgorithm,
		certificate.RawTBSCertificate, certificate.Signature); err != nil {
		return fmt.Errorf("the generated certificate failed signature verification: %w", err)
	}
	return nil
}

// Uint32 returns a pointer to value, for optional pathLenConstraint
// arguments.
func Uint32(value uint32) *uint32 { return &value }
