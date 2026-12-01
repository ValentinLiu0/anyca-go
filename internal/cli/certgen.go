/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"crypto/x509"
	"encoding/asn1"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/hsm"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// certificateOptions parameterize issueCertificate.  Exactly one subject key
// source is used: request for a verified PKCS #10 request, or subjectKey for
// an HSM-backed key.  notAfter, when non-zero, requests an exact expiry (used
// when reissuing a certificate); otherwise validityDays selects the lifetime.
type certificateOptions struct {
	issuerCertificate  []byte
	issuerKey          hsmKey
	subject            string
	subjectDER         []byte
	subjectKey         hsmKey
	request            *cert.Request
	certificateProfile string
	keyUsage           x509util.KeyUsage
	enhancedUsageOIDs  []string
	digest             x509util.Digest
	isCA               bool
	hasPathLength      bool
	pathLength         uint32
	serial             []byte
	validityDays       uint32
	notAfter           int64
	notBefore          int64
	addAKI             bool
	addSKI             bool
}

func (a *app) usageBits(profileName string, usage *config.CertificateUsage) (x509util.KeyUsage, bool) {
	var bits x509util.KeyUsage
	for _, name := range usage.BasicUsages {
		if name == "" {
			continue
		}
		bit, err := x509util.ParseKeyUsageName(name)
		if err != nil {
			a.errorf("certificate profile %s contains unsupported basic usage %s",
				profileName, name)
			return 0, false
		}
		bits |= bit
	}
	return bits, true
}

func (a *app) addPolicy(builder *cert.Builder, profileName string, policy *config.CertificatePolicy) bool {
	if profileName == "" {
		profileName = "<unset>"
	}
	// An empty policy part has no OIDs to encode; like an empty usage part it
	// simply adds no extension.
	if len(policy.CPS) == 0 {
		return true
	}
	policies := make([]x509util.Policy, 0, len(policy.CPS))
	for index := range policy.CPS {
		entry := &policy.CPS[index]
		if entry.OID == "" {
			a.errorf("certificate profile %s has an empty policy OID", profileName)
			return false
		}
		oid, err := x509util.ParseOID(entry.OID)
		if err != nil {
			a.errorf("cannot add the certificate policy of profile %s", profileName)
			return false
		}
		policies = append(policies, x509util.Policy{OID: oid, CPSURI: entry.URI})
	}
	if err := builder.AddCertificatePolicies(policies); err != nil {
		a.errorf("cannot add the certificate policy of profile %s", profileName)
		return false
	}
	return true
}

// addProfileExtensions adds the optional profile parts other than keyUsage.
// keyUsage is handled by the caller because it participates in the
// keyCertSign/is-CA checks.
func (a *app) addProfileExtensions(builder *cert.Builder, profile *config.CertificateProfile) bool {
	if profile.Usage != nil && len(profile.Usage.EnhancedUsageOIDs) > 0 {
		oids, err := parseOIDList(profile.Usage.EnhancedUsageOIDs)
		if err != nil {
			a.errorf("%v", err)
			return false
		}
		if err := builder.AddExtendedKeyUsage(oids); err != nil {
			a.errorf("%v", err)
			return false
		}
	}
	if profile.Policy != nil && !a.addPolicy(builder, profile.Name, profile.Policy) {
		return false
	}
	if profile.Template != nil {
		if err := builder.AddAuthorityInfoAccess(profile.Template.AIA.IssuerURIs, profile.Template.AIA.OCSPURIs); err != nil {
			a.errorf("%v", err)
			return false
		}
		if err := builder.AddCRLDistributionPoints(profile.Template.CRLURIs); err != nil {
			a.errorf("%v", err)
			return false
		}
	}
	return true
}

// validateCertificateProfile checks that a profile exists and that its
// contents can be encoded, so callers can reject a bad profile before doing
// any HSM work.
func (a *app) validateCertificateProfile(cfg *config.Config, name string) bool {
	profile := cfg.FindCertificateProfile(name)
	if profile == nil {
		a.errorf("unknown certificate profile: %s", name)
		return false
	}
	if profile.Usage != nil && len(profile.Usage.BasicUsages) != 0 {
		if _, ok := a.usageBits(profile.Name, profile.Usage); !ok {
			return false
		}
	}
	builder := cert.NewBuilder()
	return a.addProfileExtensions(builder, profile)
}

func tokenRandomSerial(token *hsm.Token) ([]byte, error) {
	serial, err := token.Random(x509util.RandomSerialLength)
	if err != nil {
		return nil, err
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

// resolveCertificateValidity applies the certificate validity policy shared
// with pkg/cert.
func resolveCertificateValidity(issuer *x509.Certificate, notBefore int64,
	validityDays uint32, notAfter int64) (int64, int64, error) {
	return cert.ResolveValidity(issuer, notBefore, validityDays, notAfter)
}

// keyIdentifierExtensions reports whether the certificate receives the
// subjectKeyIdentifier and authorityKeyIdentifier extensions.  The profile
// switches decide, defaulting to true when unset.  authorityKeyIdentifier
// still requires an issuer certificate, and on the CSR issuance path the
// --no-ski and --no-aki options suppress the extensions.
func keyIdentifierExtensions(profile *config.CertificateProfile,
	options *certificateOptions, selfSigned bool) (addSKI, addAKI bool) {
	addSKI = profile.IncludesSubjectKeyIdentifier()
	addAKI = !selfSigned && profile.IncludesAuthorityKeyIdentifier()
	if options.request != nil {
		addSKI = addSKI && options.addSKI
		addAKI = addAKI && options.addAKI
	}
	return addSKI, addAKI
}

// warnKeyIdentifierPolicy warns when a profile adds an extension that is
// usually omitted for the certificate type: authorityKeyIdentifier on a CA
// certificate and subjectKeyIdentifier on an end-entity certificate.
func (a *app) warnKeyIdentifierPolicy(profile *config.CertificateProfile,
	isCA, addSKI, addAKI bool) {
	if profile == nil {
		return
	}
	if isCA && addAKI {
		a.warnf("certificate profile %s adds authorityKeyIdentifier to a CA certificate; set authority_key_identifier: false in the profile to omit it", profile.Name)
	}
	if !isCA && addSKI {
		a.warnf("certificate profile %s adds subjectKeyIdentifier to an end-entity certificate; set subject_key_identifier: false in the profile to omit it", profile.Name)
	}
}

// issueCertificate is the single entry point for every certificate the CLI
// issues: CA certificates, certificates built from a PKCS #10 request, and
// OCSP signer certificates.  It validates the subject key source, the issuer
// signing key and the requested validity before encoding anything, so every
// path shares the same checks and failure modes.  A nil issuer certificate
// makes the certificate self-signed.
func (a *app) issueCertificate(cfg *config.Config, options *certificateOptions) ([]byte, bool) {
	if cfg == nil || options == nil {
		a.errorf("missing certificate parameter")
		return nil, false
	}
	request := options.request
	if options.issuerKey.provider == "" || options.issuerKey.token == "" ||
		options.issuerKey.pin == "" || options.issuerKey.label == "" {
		a.errorf("missing certificate parameter")
		return nil, false
	}
	if request != nil {
		if len(options.issuerCertificate) == 0 {
			a.errorf("missing issuer certificate")
			return nil, false
		}
		if options.certificateProfile == "" {
			a.errorf("--certificate-profile is required")
			return nil, false
		}
	} else if (options.subject == "" && len(options.subjectDER) == 0) ||
		(options.certificateProfile == "" && options.keyUsage == 0) ||
		options.subjectKey.token == "" || options.subjectKey.pin == "" ||
		options.subjectKey.label == "" {
		a.errorf("missing certificate parameter")
		return nil, false
	}
	if options.hasPathLength && !options.isCA {
		a.errorf("--path-length requires --is-ca true")
		return nil, false
	}
	selfSigned := options.issuerCertificate == nil
	if !selfSigned && len(options.issuerCertificate) == 0 {
		a.errorf("missing issuer certificate")
		return nil, false
	}

	subjectKey := options.subjectKey
	if request == nil {
		if subjectKey.provider == "" {
			subjectKey.provider = options.issuerKey.provider
		}
		if cfg.FindHSMProvider(subjectKey.provider) == nil {
			a.errorf("unknown HSM provider: %s", subjectKey.provider)
			return nil, false
		}
	}
	if cfg.FindHSMProvider(options.issuerKey.provider) == nil {
		a.errorf("unknown HSM provider: %s", options.issuerKey.provider)
		return nil, false
	}

	var issuerCertificate *x509.Certificate
	if !selfSigned {
		var err error
		issuerCertificate, err = x509.ParseCertificate(options.issuerCertificate)
		if err != nil {
			a.errorf("cannot parse the issuer certificate: %v", err)
			return nil, false
		}
	}
	notBefore, notAfter, err := resolveCertificateValidity(issuerCertificate,
		options.notBefore, options.validityDays, options.notAfter)
	if err != nil {
		a.errorf("%v", err)
		return nil, false
	}

	var profile *config.CertificateProfile
	keyUsage := options.keyUsage
	enhancedOIDs := options.enhancedUsageOIDs
	hasKeyUsage := keyUsage != 0
	if options.certificateProfile != "" {
		profile = cfg.FindCertificateProfile(options.certificateProfile)
		if profile == nil {
			a.errorf("unknown certificate profile: %s", options.certificateProfile)
			return nil, false
		}
		if profile.Usage != nil {
			if len(profile.Usage.BasicUsages) != 0 {
				var ok bool
				keyUsage, ok = a.usageBits(profile.Name, profile.Usage)
				if !ok {
					return nil, false
				}
				hasKeyUsage = true
			} else {
				keyUsage = 0
				hasKeyUsage = false
			}
			enhancedOIDs = profile.Usage.EnhancedUsageOIDs
		}
	}
	if hasKeyUsage && keyUsage&x509util.KUKeyCertSign != 0 && !options.isCA {
		if profile != nil {
			a.errorf("certificate profile %s requires --is-ca true", profile.Name)
		} else {
			a.errorf("keyCertSign requires --is-ca true")
		}
		return nil, false
	}

	builder := cert.NewBuilder()
	if !selfSigned {
		if err := builder.SetIssuerCertificate(options.issuerCertificate); err != nil {
			a.errorf("%v", err)
			return nil, false
		}
	}
	var subjectErr error
	switch {
	case request != nil:
		subjectErr = builder.SetSubjectDER(request.SubjectDER)
	case len(options.subjectDER) != 0:
		subjectErr = builder.SetSubjectDER(options.subjectDER)
	default:
		subjectErr = builder.SetSubject(options.subject)
	}
	if subjectErr != nil {
		a.errorf("%v", subjectErr)
		return nil, false
	}
	if err := builder.SetValidityRange(notBefore, notAfter); err != nil {
		a.errorf("%v", err)
		return nil, false
	}

	sessions := a.newHSMSessions(cfg)
	defer sessions.close()

	var subjectInfo *hsm.KeyInfo
	if request == nil {
		subjectToken, ok := sessions.openProvider(subjectKey.provider, subjectKey.token, subjectKey.pin)
		if !ok {
			return nil, false
		}
		subjectInfo, err = subjectToken.PublicKey(subjectKey.label)
		if err != nil {
			a.hsmLog("hsm_get_public_key", err)
			return nil, false
		}
		if err := builder.SetPublicKey(subjectInfo.Public); err != nil {
			a.errorf("cannot encode the subject public key")
			return nil, false
		}
	} else if err := builder.SetPublicKeyDER(request.PublicKeyDER); err != nil {
		a.errorf("%v", err)
		return nil, false
	}

	// The profile switches decide the key identifier extensions; both default
	// to true, and authorityKeyIdentifier needs an issuer certificate.
	addSubjectKeyIdentifier, addAuthorityKeyIdentifier := keyIdentifierExtensions(profile, options, selfSigned)
	a.warnKeyIdentifierPolicy(profile, options.isCA, addSubjectKeyIdentifier, addAuthorityKeyIdentifier)
	if addSubjectKeyIdentifier {
		if err := builder.AddSubjectKeyIdentifier(); err != nil {
			a.errorf("%v", err)
			return nil, false
		}
	}
	if addAuthorityKeyIdentifier {
		if err := builder.AddAuthorityKeyIdentifier(); err != nil {
			a.errorf("%v", err)
			return nil, false
		}
	}
	var pathLength *uint32
	if options.hasPathLength {
		pathLength = cert.Uint32(options.pathLength)
	}
	if err := builder.AddBasicConstraints(options.isCA, pathLength); err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	if hasKeyUsage {
		if err := builder.AddKeyUsage(keyUsage); err != nil {
			a.errorf("%v", err)
			return nil, false
		}
	}
	if profile != nil {
		if !a.addProfileExtensions(builder, profile) {
			return nil, false
		}
	} else if !selfSigned && len(enhancedOIDs) > 0 {
		oids, err := parseOIDList(enhancedOIDs)
		if err != nil {
			a.errorf("%v", err)
			return nil, false
		}
		if err := builder.AddExtendedKeyUsage(oids); err != nil {
			a.errorf("%v", err)
			return nil, false
		}
	}
	if request != nil {
		san, ok := a.requestSubjectAltName(request)
		if !ok {
			return nil, false
		}
		subjectEmpty := x509util.IsEmptyNameDER(request.SubjectDER)
		if subjectEmpty && !san.present {
			a.errorf("the certificate request has an empty subject; a subjectAltName extension is required")
			return nil, false
		}
		if san.present {
			if err := builder.AddExtension(x509util.OIDSubjectAltName, san.critical || subjectEmpty, san.value); err != nil {
				a.errorf("cannot add the subjectAltName extension")
				return nil, false
			}
		}
	}

	issuerToken, ok := sessions.openKey(options.issuerKey)
	if !ok {
		return nil, false
	}
	issuerInfo, err := issuerToken.PublicKey(options.issuerKey.label)
	if err != nil {
		a.hsmLog("hsm_get_public_key", err)
		return nil, false
	}
	if _, err := options.digest.Scheme(issuerInfo.Public); err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	// Fail with the configuration error before encoding anything when the
	// signing key does not belong to the issuer certificate.  The builder
	// checks the same property through the generated signature as a backstop.
	if selfSigned {
		if subjectInfo == nil || !hsm.EqualPublicKey(issuerInfo.Public, subjectInfo.Public) {
			a.errorf("the self-signed certificate subject key does not match the signing key")
			return nil, false
		}
	} else if !hsm.EqualPublicKey(issuerInfo.Public, issuerCertificate.PublicKey) {
		a.errorf("the issuer signing key does not match the issuer certificate")
		return nil, false
	}

	serial := options.serial
	if len(serial) == 0 {
		serial, err = tokenRandomSerial(issuerToken)
		if err != nil {
			a.hsmLog("hsm_random", err)
			return nil, false
		}
	}
	if err := builder.SetSerial(serial); err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	signer, err := issuerToken.Signer(options.issuerKey.label)
	if err != nil {
		a.hsmLog("hsm_get_signer", err)
		return nil, false
	}
	der, err := builder.Create(signer, options.digest)
	if err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	return der, true
}

func parseOIDList(texts []string) ([]asn1.ObjectIdentifier, error) {
	oids := make([]asn1.ObjectIdentifier, 0, len(texts))
	for _, text := range texts {
		oid, err := x509util.ParseOID(text)
		if err != nil {
			return nil, err
		}
		oids = append(oids, oid)
	}
	return oids, nil
}

// requestedExtension is one extension requested by a CSR, copied so the
// caller can decide how to encode it.
type requestedExtension struct {
	present  bool
	critical bool
	value    []byte
}

// requestSubjectAltName extracts and validates the subjectAltName requested
// by a CSR.  At most one such extension is allowed.
func (a *app) requestSubjectAltName(request *cert.Request) (requestedExtension, bool) {
	var san requestedExtension
	for index := range request.Extensions {
		extension := &request.Extensions[index]
		if !extension.Id.Equal(x509util.OIDSubjectAltName) {
			continue
		}
		if san.present {
			a.errorf("duplicate subjectAltName in CSR")
			return san, false
		}
		if err := x509util.ValidateSubjectAltName(extension.Value); err != nil {
			a.errorf("invalid subjectAltName in CSR: %v", err)
			return san, false
		}
		san = requestedExtension{
			present:  true,
			critical: extension.Critical,
			value:    append([]byte(nil), extension.Value...),
		}
	}
	return san, true
}

// ocspSignerOptions parameterize generateOCSPSignerCertificate.  notAfter
// preserves an existing signer's exact expiry when it is reissued.
type ocspSignerOptions struct {
	caName            string
	issuerCertificate []byte
	issuerKey         hsmKey
	signerKey         hsmKey
	digest            x509util.Digest
	subject           string
	subjectDER        []byte
	validityDays      uint32
	notAfter          int64
	serial            []byte
}

// generateOCSPSignerCertificate generates the fixed-profile OCSP signing
// certificate through the common issuance path.
func (a *app) generateOCSPSignerCertificate(cfg *config.Config,
	options *ocspSignerOptions) ([]byte, bool) {
	if cfg == nil || options == nil || options.caName == "" ||
		len(options.issuerCertificate) == 0 {
		a.errorf("missing certificate parameter")
		return nil, false
	}
	subject := options.subject
	if subject == "" && len(options.subjectDER) == 0 {
		defaultSubject, err := ca.DefaultOCSPSignerSubject(options.caName)
		if err != nil {
			a.errorf("out of memory")
			return nil, false
		}
		subject = defaultSubject
	}
	notBefore := int64(0)
	if now := time.Now().Unix(); now > 3600 {
		notBefore = now - 3600
	}
	// The backdated notBefore tolerates clock skew, but the signer must still
	// start no earlier than its issuer.
	if issuer, err := x509.ParseCertificate(options.issuerCertificate); err == nil {
		if issuerNotBefore := issuer.NotBefore.Unix(); notBefore < issuerNotBefore {
			notBefore = issuerNotBefore
		}
	}
	return a.issueCertificate(cfg, &certificateOptions{
		issuerCertificate: options.issuerCertificate,
		issuerKey:         options.issuerKey,
		subject:           subject,
		subjectDER:        options.subjectDER,
		subjectKey:        options.signerKey,
		keyUsage:          x509util.KUDigitalSignature,
		enhancedUsageOIDs: []string{x509util.OIDOCSPSigning.String()},
		digest:            options.digest,
		serial:            options.serial,
		validityDays:      options.validityDays,
		notAfter:          options.notAfter,
		notBefore:         notBefore,
	})
}
