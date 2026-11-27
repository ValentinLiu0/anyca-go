/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"crypto/x509"
	"errors"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/core"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

const (
	defaultValidityDays  uint32 = 3650
	defaultCRLPeriodMin  uint32 = 7 * 24 * 60
	defaultOCSPPeriodMin uint32 = 10
	defaultRSABits       uint32 = 3072
)

type caOptions struct {
	name               optionValue
	caName             optionValue
	caID               optionValue
	keyURI             optionValue
	caCertPath         optionValue
	ocspKeyURI         optionValue
	subject            optionValue
	certificateProfile optionValue
	keyType            optionValue
	rsaBits            optionValue
	ecCurve            optionValue
	crlPeriodMin       optionValue
	ocspPeriodMin      optionValue
	ocspEndpoint       optionValue
	signerHash         optionValue
	all                bool
}

// The C option tables map directly onto these spec lists.  Each command has
// its own list because the same field name can be reused with different
// meanings (for example ca update's --in).
func caImportOptionSpecs(options *caOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--name", &options.name),
		valueSpec("--key-uri", &options.keyURI),
		valueSpec("--in", &options.caCertPath),
		valueSpec("--ocsp-key-uri", &options.ocspKeyURI),
		valueSpec("--ocsp-responder-endpoint", &options.ocspEndpoint),
		valueSpec("--crl-publish-period-min", &options.crlPeriodMin),
		valueSpec("--ocsp-update-period-min", &options.ocspPeriodMin),
		valueSpec("--ocsp-signer-hash-algorithm", &options.signerHash),
	}
}

func caCreateOptionSpecs(options *caOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--name", &options.name),
		valueSpec("--key-uri", &options.keyURI),
		valueSpec("--ocsp-key-uri", &options.ocspKeyURI),
		valueSpec("--subject", &options.subject),
		valueSpec("--certificate-profile", &options.certificateProfile),
		valueSpec("--key-type", &options.keyType),
		valueSpec("--rsa-bits", &options.rsaBits),
		valueSpec("--ec-curve", &options.ecCurve),
		valueSpec("--crl-publish-period-min", &options.crlPeriodMin),
		valueSpec("--ocsp-update-period-min", &options.ocspPeriodMin),
		valueSpec("--ocsp-responder-endpoint", &options.ocspEndpoint),
		valueSpec("--ocsp-signer-hash-algorithm", &options.signerHash),
	}
}

func caUpdateOptionSpecs(options *caOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
		valueSpec("--key-uri", &options.keyURI),
		valueSpec("--in", &options.caCertPath),
		valueSpec("--ocsp-key-uri", &options.ocspKeyURI),
		valueSpec("--crl-publish-period-min", &options.crlPeriodMin),
		valueSpec("--ocsp-update-period-min", &options.ocspPeriodMin),
		valueSpec("--ocsp-responder-endpoint", &options.ocspEndpoint),
		valueSpec("--ocsp-signer-hash-algorithm", &options.signerHash),
	}
}

func caSelectorSpecs(options *caOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
	}
}

func caPublishSpecs(options *caOptions, all bool) []optionSpec {
	specs := []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
	}
	if all {
		specs = append(specs, boolSpec("--all", &options.all))
	}
	return specs
}

func (a *app) caConfigAvailable(database *store.Store, name, endpoint optionValue) bool {
	configs, err := database.ListCAConfigs()
	if err != nil {
		a.errorf("cannot check the existing CA configurations")
		return false
	}
	for index := range configs {
		if name.given && configs[index].Name == name.text {
			a.errorf("CA name is already in use: %s", name.text)
			return false
		}
		if endpoint.given && configs[index].OCSPResponderEndpoint == endpoint.text {
			a.errorf("OCSP responder endpoint is already in use: %s", endpoint.text)
			return false
		}
	}
	return true
}

func (a *app) caValidate(options *caOptions) (x509util.Digest, bool) {
	digest := x509util.SHA384
	if !ca.NameIsValid(options.name.text) {
		a.errorf("invalid CA name: %s", options.name.text)
		return digest, false
	}
	if !ca.EndpointIsValid(options.ocspEndpoint.text) {
		endpoint := options.ocspEndpoint.text
		if endpoint == "" {
			endpoint = "<empty>"
		}
		a.errorf("invalid --ocsp-responder-endpoint: %s", endpoint)
		return digest, false
	}
	if options.signerHash.given {
		parsed, err := x509util.ParseDigest(options.signerHash.text)
		if err != nil {
			a.errorf("invalid --ocsp-signer-hash-algorithm: %s", options.signerHash.text)
			return digest, false
		}
		digest = parsed
	}
	a.warnDeprecatedDigest(digest, "--ocsp-signer-hash-algorithm")
	return digest, true
}

// validateCAPeriods validates the optional publication periods before any
// HSM work, so a bad value cannot leave generated keys behind.
func (a *app) validateCAPeriods(options *caOptions) bool {
	if options.crlPeriodMin.given {
		if _, ok := parseUint32Optional(options.crlPeriodMin.text); !ok {
			a.errorf("invalid --crl-publish-period-min: %s", options.crlPeriodMin.text)
			return false
		}
	}
	if options.ocspPeriodMin.given {
		if _, ok := parseUint32Optional(options.ocspPeriodMin.text); !ok {
			a.errorf("invalid --ocsp-update-period-min: %s", options.ocspPeriodMin.text)
			return false
		}
	}
	return true
}

// storeCA writes the CA configuration and validates the new identity before
// reporting success.  On failure the configuration row is removed.
func (a *app) storeCA(cfg *config.Config, database *store.Store, options *caOptions, caKey, signerKey hsmKey,
	caCert, ocspCert []byte, digest x509util.Digest) bool {
	configuration := &store.CAConfig{
		Name:                  options.name.text,
		HSMProvider:           caKey.provider,
		TokenLabel:            caKey.token,
		PIN:                   caKey.pin,
		KeyLabel:              caKey.label,
		CACert:                caCert,
		OCSPSignerHSMProvider: signerKey.provider,
		OCSPSignerTokenLabel:  signerKey.token,
		OCSPSignerPIN:         signerKey.pin,
		OCSPSignerKeyLabel:    signerKey.label,
		OCSPSignerCert:        ocspCert,
		OCSPSignerDigest:      digest.String(),
		OCSPResponderEndpoint: options.ocspEndpoint.text,
		CRLPeriodMin:          defaultCRLPeriodMin,
		OCSPUpdatePeriodMin:   defaultOCSPPeriodMin,
	}
	if options.crlPeriodMin.given {
		value, ok := parseUint32Optional(options.crlPeriodMin.text)
		if !ok {
			a.errorf("invalid --crl-publish-period-min: %s", options.crlPeriodMin.text)
			return false
		}
		configuration.CRLPeriodMin = value
	}
	if options.ocspPeriodMin.given {
		value, ok := parseUint32Optional(options.ocspPeriodMin.text)
		if !ok {
			a.errorf("invalid --ocsp-update-period-min: %s", options.ocspPeriodMin.text)
			return false
		}
		configuration.OCSPUpdatePeriodMin = value
	}

	err := database.AddCAConfig(configuration)
	if errors.Is(err, store.ErrDuplicate) {
		a.errorf("CA name or OCSP responder endpoint is already in use; delete the existing CA first")
		return false
	}
	if err != nil {
		a.errorf("cannot add the CA configuration")
		return false
	}
	added := true
	rollback := func() {
		if added {
			if err := database.DeleteCAConfig(options.name.text); err != nil {
				a.warnf("cannot roll back the CA configuration")
			}
		}
	}

	loaded, err := ca.Load(caCert, ocspCert, options.name.text)
	if err != nil {
		a.errorf("cannot load CA certificate: %s", options.name.text)
		rollback()
		return false
	}
	if !a.keyMatchesCertificate(cfg, caKey, loaded.Certificate(), "CA") ||
		!a.keyMatchesCertificate(cfg, signerKey, loaded.SignerCertificate(), "OCSP signer") {
		a.errorf("the HSM key does not match the certificate for CA %s", options.name.text)
		rollback()
		return false
	}
	storeID, err := core.RegisterCAIdentity(database, loaded)
	if err != nil {
		a.errorf("cannot register CA %s in the store", loaded.Name)
		rollback()
		return false
	}
	record := store.Certificate{
		Serial:   ca.CertificateSerial(loaded.SignerCertificate()),
		NotAfter: ca.CertificateNotAfter(loaded.SignerCertificate()),
	}
	if err := database.AddCertificate(storeID, record); err != nil && !errors.Is(err, store.ErrDuplicate) {
		a.errorf("cannot record the generated OCSP signing certificate")
		rollback()
		return false
	}
	return true
}

func (a *app) caCreate(options *caOptions) int {
	if !a.requireOption(options.name.text, "--name") ||
		!a.requireOption(options.keyURI.text, "--key-uri") ||
		!a.requireOption(options.ocspKeyURI.text, "--ocsp-key-uri") ||
		!a.requireOption(options.ocspEndpoint.text, "--ocsp-responder-endpoint") {
		return 1
	}
	digest, ok := a.caValidate(options)
	if !ok {
		return 1
	}
	if !a.validateCAPeriods(options) {
		return 1
	}
	keyType := options.keyType.or("rsa")
	ecCurve := options.ecCurve.or("p384")
	rsaBits := defaultRSABits
	if options.rsaBits.given {
		bits, ok := parseUint32Optional(options.rsaBits.text)
		if !ok || bits < 2048 || bits > 16384 {
			a.errorf("invalid --rsa-bits: %s (2048..16384)", options.rsaBits.text)
			return 1
		}
		rsaBits = bits
	}
	certificateProfile := options.certificateProfile.or("ca")

	context, ok := a.contextInit(false)
	if !ok {
		return 1
	}
	defer context.close()

	if !a.caConfigAvailable(context.store, options.name, options.ocspEndpoint) {
		return 1
	}
	caKey, ok := a.parseURIForCA(context.cfg, options.keyURI.text, "--key-uri")
	if !ok {
		return 1
	}
	signerKey, ok := a.parseURIForCA(context.cfg, options.ocspKeyURI.text, "--ocsp-key-uri")
	if !ok {
		return 1
	}

	subject := options.subject.or("")
	if subject == "" {
		subject = defaultCASubject(options.name.text)
	}
	// Validate the profile and subject before generating any key, so an
	// invalid configuration cannot leave key pairs behind in the token.
	if !a.validateCertificateProfile(context.cfg, certificateProfile) {
		return 1
	}
	if _, err := x509util.ParseSubject(subject); err != nil {
		a.errorf("%v", err)
		return 1
	}

	caKeyGenerated := false
	signerKeyGenerated := false
	status := 1
	defer func() {
		if status != 0 {
			if signerKeyGenerated && !a.deleteKeyPair(context.cfg, signerKey) {
				a.warnf("cannot remove the generated %s key %q from the token; delete it manually",
					"OCSP signer", signerKey.label)
			}
			if caKeyGenerated && !a.deleteKeyPair(context.cfg, caKey) {
				a.warnf("cannot remove the generated %s key %q from the token; delete it manually",
					"CA", caKey.label)
			}
		}
	}()

	if !a.generateKeyPair(context.cfg, caKey, keyType, rsaBits, ecCurve) {
		a.errorf("cannot generate the CA key pair in the token")
		return 1
	}
	caKeyGenerated = true
	if !a.generateKeyPair(context.cfg, signerKey, keyType, rsaBits, ecCurve) {
		a.errorf("cannot generate the OCSP signer key pair in the token")
		return 1
	}
	signerKeyGenerated = true

	caCertificate, ok := a.issueCertificate(context.cfg, &certificateOptions{
		issuerKey:          caKey,
		subjectKey:         caKey,
		subject:            subject,
		certificateProfile: certificateProfile,
		digest:             digest,
		isCA:               true,
		validityDays:       defaultValidityDays,
	})
	if !ok {
		a.errorf("cannot generate the CA certificate")
		return 1
	}
	ocspCertificate, ok := a.generateOCSPSignerCertificate(context.cfg, &ocspSignerOptions{
		caName:            options.name.text,
		issuerCertificate: caCertificate,
		issuerKey:         caKey,
		signerKey:         signerKey,
		digest:            digest,
	})
	if !ok {
		a.errorf("cannot generate the OCSP signing certificate for CA %s", options.name.text)
		return 1
	}
	if !a.storeCA(context.cfg, context.store, options, caKey, signerKey, caCertificate, ocspCertificate, digest) {
		return 1
	}
	a.publishCACertificateIfConfigured(context.cfg, options.name.text, caCertificate)
	a.printf("Created CA: %s\n", options.name.text)
	status = 0
	return 0
}

func (a *app) caImport(options *caOptions) int {
	if !a.requireOption(options.name.text, "--name") ||
		!a.requireOption(options.keyURI.text, "--key-uri") ||
		!a.requireOption(options.caCertPath.text, "--in") ||
		!a.requireOption(options.ocspKeyURI.text, "--ocsp-key-uri") ||
		!a.requireOption(options.ocspEndpoint.text, "--ocsp-responder-endpoint") {
		return 1
	}
	digest, ok := a.caValidate(options)
	if !ok {
		return 1
	}
	if !a.validateCAPeriods(options) {
		return 1
	}
	context, ok := a.contextInit(false)
	if !ok {
		return 1
	}
	defer context.close()

	if !a.caConfigAvailable(context.store, options.name, options.ocspEndpoint) {
		return 1
	}
	caKey, ok := a.parseURIForCA(context.cfg, options.keyURI.text, "--key-uri")
	if !ok {
		return 1
	}
	signerKey, ok := a.parseURIForCA(context.cfg, options.ocspKeyURI.text, "--ocsp-key-uri")
	if !ok {
		return 1
	}
	caCertificate, ok := a.readDERCertificate(options.caCertPath.text, "CA certificate")
	if !ok {
		return 1
	}
	ocspCertificate, ok := a.generateOCSPSignerCertificate(context.cfg, &ocspSignerOptions{
		caName:            options.name.text,
		issuerCertificate: caCertificate,
		issuerKey:         caKey,
		signerKey:         signerKey,
		digest:            digest,
	})
	if !ok {
		a.errorf("cannot generate the OCSP signing certificate for CA %s", options.name.text)
		return 1
	}
	if !a.storeCA(context.cfg, context.store, options, caKey, signerKey, caCertificate, ocspCertificate, digest) {
		return 1
	}
	a.publishCACertificateIfConfigured(context.cfg, options.name.text, caCertificate)
	a.printf("Imported CA: %s\n", options.name.text)
	return 0
}

func caUpdateChangeCount(options *caOptions) int {
	count := 0
	for _, field := range []optionValue{
		options.keyURI, options.caCertPath, options.ocspKeyURI,
		options.signerHash, options.crlPeriodMin, options.ocspPeriodMin,
		options.ocspEndpoint,
	} {
		if field.given {
			count++
		}
	}
	return count
}

func (a *app) caUpdate(options *caOptions) int {
	changes := caUpdateChangeCount(options)
	if changes == 0 {
		a.errorf("ca update requires at least one field option")
		return 1
	}
	context, ok := a.contextInit(false)
	if !ok {
		return 1
	}
	defer context.close()

	caName, ok := a.caSelectionResolve(context.store, options.caName, options.caID, false)
	if !ok {
		return 1
	}
	configuration, err := context.store.GetCAConfig(caName)
	if errors.Is(err, store.ErrNotFound) {
		a.errorf("unknown CA: %s", caName)
		return 1
	}
	if err != nil {
		a.errorf("cannot read the CA configuration: %s", caName)
		return 1
	}

	var previousIdentity *ca.CA
	if options.caCertPath.given {
		parsed, err := ca.ParseIdentity(configuration.CACert, configuration.Name)
		if err != nil {
			a.errorf("cannot parse the current CA certificate: %v", err)
			return 1
		}
		previousIdentity = parsed
	}

	if options.keyURI.given {
		key, ok := a.parseURIForCA(context.cfg, options.keyURI.text, "--key-uri")
		if !ok {
			return 1
		}
		configuration.HSMProvider = key.provider
		configuration.TokenLabel = key.token
		configuration.PIN = key.pin
		configuration.KeyLabel = key.label
	}
	if options.ocspKeyURI.given {
		key, ok := a.parseURIForCA(context.cfg, options.ocspKeyURI.text, "--ocsp-key-uri")
		if !ok {
			return 1
		}
		configuration.OCSPSignerHSMProvider = key.provider
		configuration.OCSPSignerTokenLabel = key.token
		configuration.OCSPSignerPIN = key.pin
		configuration.OCSPSignerKeyLabel = key.label
	}
	if options.caCertPath.given {
		data, ok := a.readDERCertificate(options.caCertPath.text, "CA certificate")
		if !ok {
			return 1
		}
		nextIdentity, err := ca.ParseIdentity(data, configuration.Name)
		if err != nil {
			a.errorf("cannot parse the replacement CA certificate: %v", err)
			return 1
		}
		if previousIdentity.SPKIHash() != nextIdentity.SPKIHash() {
			a.errorf("the replacement CA certificate uses a different key; a CA key cannot be replaced in place; create a new CA under a different name with 'ca create' or 'ca import'")
			return 1
		}
		if !bytes.Equal(previousIdentity.Certificate().RawSubject,
			nextIdentity.Certificate().RawSubject) {
			a.errorf("the replacement CA certificate has a different subject; a CA renewal must keep its subject; create a new CA under a different name with 'ca create' or 'ca import'")
			return 1
		}
		configuration.CACert = data
	}
	if options.signerHash.given {
		digest, err := x509util.ParseDigest(options.signerHash.text)
		if err != nil {
			a.errorf("invalid --ocsp-signer-hash-algorithm: %s", options.signerHash.text)
			return 1
		}
		configuration.OCSPSignerDigest = digest.String()
		a.warnDeprecatedDigest(digest, "--ocsp-signer-hash-algorithm")
	}
	if options.crlPeriodMin.given {
		value, ok := parseUint32Optional(options.crlPeriodMin.text)
		if !ok {
			a.errorf("invalid --crl-publish-period-min: %s", options.crlPeriodMin.text)
			return 1
		}
		configuration.CRLPeriodMin = value
	}
	if options.ocspPeriodMin.given {
		value, ok := parseUint32Optional(options.ocspPeriodMin.text)
		if !ok {
			a.errorf("invalid --ocsp-update-period-min: %s", options.ocspPeriodMin.text)
			return 1
		}
		configuration.OCSPUpdatePeriodMin = value
	}
	if options.ocspEndpoint.given {
		if !ca.EndpointIsValid(options.ocspEndpoint.text) {
			a.errorf("invalid --ocsp-responder-endpoint: %s", options.ocspEndpoint.text)
			return 1
		}
		configuration.OCSPResponderEndpoint = options.ocspEndpoint.text
	}

	identityChanged := options.keyURI.given || options.caCertPath.given ||
		options.ocspKeyURI.given || options.signerHash.given
	signerReissued := false
	if identityChanged {
		var valid bool
		signerReissued, valid = a.caUpdateValidate(context.cfg, configuration,
			options.ocspKeyURI.given || options.signerHash.given)
		if !valid {
			return 1
		}
	}
	var recorded *recordedCertificate
	if signerReissued {
		var ok bool
		recorded, ok = a.recordIssuedCertificate(context.store, configuration.Name,
			configuration.CACert, configuration.OCSPSignerCert)
		if !ok {
			a.errorf("cannot record the reissued OCSP signing certificate; nothing was updated")
			return 1
		}
	}

	err = context.store.UpdateCAConfig(configuration)
	if err != nil && recorded != nil {
		if deleteErr := context.store.DeleteCertificate(recorded.caID, recorded.serial); deleteErr != nil {
			a.warnf("cannot remove the certificate record left by the failed update")
		}
	}
	if errors.Is(err, store.ErrDuplicate) {
		a.errorf("OCSP responder endpoint is already in use")
		return 1
	}
	if errors.Is(err, store.ErrNotFound) {
		a.errorf("unknown CA: %s", configuration.Name)
		return 1
	}
	if err != nil {
		a.errorf("cannot update the CA configuration")
		return 1
	}
	if options.caCertPath.given {
		a.publishCACertificateIfConfigured(context.cfg, configuration.Name, configuration.CACert)
	}
	a.printRecordedCertificate(configuration.Name, recorded)
	suffix := ""
	if signerReissued {
		suffix = "; OCSP signing certificate reissued"
	}
	a.printf("Updated CA %s: %d field(s)%s (applied on the next OCSP response or CRL check)\n",
		configuration.Name, changes, suffix)
	return 0
}

// caUpdateValidate checks the new identity and reissues the OCSP signer
// certificate when it no longer matches.  A replacement certificate is
// written into configuration.
func (a *app) caUpdateValidate(cfg *config.Config, configuration *store.CAConfig,
	forceReissue bool) (bool, bool) {
	caKey, signerKey := caConfigKeys(configuration)
	if len(configuration.CACert) == 0 {
		a.errorf("the CA has no stored certificate")
		return false, false
	}
	loaded, err := ca.Load(configuration.CACert, nil, configuration.Name)
	if err != nil {
		a.errorf("cannot load the CA certificate; nothing was updated")
		return false, false
	}
	if !a.keyMatchesCertificate(cfg, caKey, loaded.Certificate(), "CA") {
		a.errorf("the CA key does not match the CA certificate; nothing was updated")
		return false, false
	}

	authorized := false
	if !forceReissue && len(configuration.OCSPSignerCert) != 0 {
		if probe, err := ca.Load(configuration.CACert, configuration.OCSPSignerCert, configuration.Name); err == nil {
			authorized = a.keyMatchesCertificate(cfg, signerKey, probe.SignerCertificate(), "OCSP signer")
		}
	}
	if authorized {
		return false, true
	}

	digest := x509util.SHA384
	if configuration.OCSPSignerDigest != "" {
		parsed, err := x509util.ParseDigest(configuration.OCSPSignerDigest)
		if err != nil {
			a.errorf("the CA has an invalid OCSP signer digest: %s", configuration.OCSPSignerDigest)
			return false, false
		}
		digest = parsed
	}
	a.warnDeprecatedDigest(digest, "the stored OCSP signer digest")
	// Preserve the existing signer subject and exact expiry instead of
	// silently reverting a customized signer certificate to the defaults.  An
	// already-expired signer falls back to the default lifetime, which also
	// avoids asking the builder for an empty validity period.
	var subjectDER []byte
	var notAfter int64
	if len(configuration.OCSPSignerCert) != 0 {
		if existing, err := x509.ParseCertificate(configuration.OCSPSignerCert); err == nil {
			subjectDER = existing.RawSubject
			if existing.NotAfter.After(time.Now()) {
				notAfter = existing.NotAfter.Unix()
			}
		}
	}
	generated, ok := a.generateOCSPSignerCertificate(cfg, &ocspSignerOptions{
		caName:            configuration.Name,
		issuerCertificate: configuration.CACert,
		issuerKey:         caKey,
		signerKey:         signerKey,
		digest:            digest,
		subjectDER:        subjectDER,
		notAfter:          notAfter,
	})
	if !ok {
		a.errorf("cannot reissue the OCSP signing certificate; nothing was updated")
		return false, false
	}
	probe, err := ca.Load(configuration.CACert, generated, configuration.Name)
	if err != nil {
		a.errorf("the reissued OCSP signing certificate is not authorized by the CA; nothing was updated")
		return false, false
	}
	if !a.keyMatchesCertificate(cfg, signerKey, probe.SignerCertificate(), "OCSP signer") {
		a.errorf("the OCSP signer key does not match the reissued certificate; nothing was updated")
		return false, false
	}
	configuration.OCSPSignerCert = generated
	return true, true
}

func caConfigKeys(configuration *store.CAConfig) (hsmKey, hsmKey) {
	signerProvider := configuration.OCSPSignerHSMProvider
	if signerProvider == "" {
		signerProvider = configuration.HSMProvider
	}
	return hsmKey{
		provider: configuration.HSMProvider,
		token:    configuration.TokenLabel,
		pin:      configuration.PIN,
		label:    configuration.KeyLabel,
	}, hsmKey{
		provider: signerProvider,
		token:    configuration.OCSPSignerTokenLabel,
		pin:      configuration.OCSPSignerPIN,
		label:    configuration.OCSPSignerKeyLabel,
	}
}

func (a *app) caDelete(options *caOptions) int {
	context, ok := a.contextInit(false)
	if !ok {
		return 1
	}
	defer context.close()
	caName, ok := a.caSelectionResolve(context.store, options.caName, options.caID, false)
	if !ok {
		return 1
	}
	err := context.store.DeleteCAConfig(caName)
	if errors.Is(err, store.ErrNotFound) {
		a.errorf("unknown CA: %s", caName)
		return 1
	}
	if err != nil {
		a.errorf("cannot delete the CA configuration: %s", caName)
		return 1
	}
	a.printf("Deleted CA configuration: %s (stored certificate records are kept)\n", caName)
	return 0
}

func latestCARecord(records []store.CARecord, name string) *store.CARecord {
	var latest *store.CARecord
	for index := range records {
		if records[index].Name != name {
			continue
		}
		if latest == nil || records[index].ID > latest.ID {
			latest = &records[index]
		}
	}
	return latest
}

// currentCARecord returns the store record that matches the certificate
// currently configured for the named CA.  A name can have several records
// after a key rollback; the newest id is not necessarily the identity the
// server uses, so the record is selected by the certificate's key hash.
func currentCARecord(records []store.CARecord, name string, caDER []byte) *store.CARecord {
	identity, err := ca.ParseIdentity(caDER, name)
	if err != nil {
		return latestCARecord(records, name)
	}
	hash := identity.SPKIHash()
	for index := range records {
		if records[index].Name == name && bytes.Equal(records[index].KeyHash[:], hash[:]) {
			return &records[index]
		}
	}
	return nil
}

func orUnset(value string) string {
	if value == "" {
		return "<unset>"
	}
	return value
}

func (a *app) caList() int {
	context, ok := a.contextInit(false)
	if !ok {
		return 1
	}
	defer context.close()
	configs, err := context.store.ListCAConfigs()
	if err != nil {
		a.errorf("cannot list CA configurations")
		return 1
	}
	records, err := context.store.ListCAs()
	if err != nil {
		a.errorf("cannot list CAs")
		return 1
	}
	for index := range configs {
		entry := &configs[index]
		record := currentCARecord(records, entry.Name, entry.CACert)
		if index != 0 {
			a.printf("\n")
		}
		if record != nil {
			a.printf("CA %s (id %d)\n", orUnset(entry.Name), record.ID)
		} else {
			a.printf("CA %s (not registered)\n", orUnset(entry.Name))
		}
		signerProvider := entry.OCSPSignerHSMProvider
		if signerProvider == "" {
			signerProvider = entry.HSMProvider
		}
		a.printf("  key: %s/%s/%s\n", orUnset(entry.HSMProvider),
			orUnset(entry.TokenLabel), orUnset(entry.KeyLabel))
		a.printf("  OCSP signer: %s/%s/%s\n", orUnset(signerProvider),
			orUnset(entry.OCSPSignerTokenLabel), orUnset(entry.OCSPSignerKeyLabel))
		a.printf("  OCSP digest: %s\n", orUnset(entry.OCSPSignerDigest))
		a.printf("  endpoint: %s\n", orUnset(entry.OCSPResponderEndpoint))
		a.printf("  periods: CRL %d min, OCSP %d min, CRL number %d\n",
			entry.CRLPeriodMin, entry.OCSPUpdatePeriodMin, entry.CRLNumber)
		if record != nil {
			a.printf("  key hash: %s\n", bytesToHex(record.KeyHash[:]))
		}
	}
	if len(configs) == 0 {
		a.printf("No CA configurations.\n")
	}
	return 0
}

func (a *app) publishCRLs(options *caOptions, single bool) int {
	command := "crl publish"
	if single {
		command = "ca publish-crl"
	}
	if options.all && (options.caName.given || options.caID.given) {
		a.errorf("--all cannot be combined with --ca-name or --ca-id")
		return 1
	}
	if !options.all && !options.caName.given && !options.caID.given {
		requirement := "--ca-name, --ca-id or --all"
		if single {
			requirement = "--ca-name or --ca-id"
		}
		a.errorf("%s requires %s", command, requirement)
		return 1
	}
	if options.caName.given && options.caID.given {
		a.errorf("--ca-name and --ca-id are mutually exclusive")
		return 1
	}
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	if cfg.Store.Path == "" {
		a.errorf("-d/--database is required")
		return 1
	}
	if cfg.CRLPublicPath == "" {
		a.errorf("--crl-publish-path is required")
		return 1
	}
	coreInstance, err := core.Open(cfg, core.Options{})
	if err != nil {
		a.errorf("cannot initialize the core")
		return 1
	}
	defer coreInstance.Close()

	caName := ""
	if !options.all {
		name, ok := a.caSelectionResolve(coreInstance.Store(), options.caName, options.caID, false)
		if !ok {
			return 1
		}
		caName = name
	}

	published := 0
	failed := 0
	found := false
	for _, runtime := range coreInstance.CAs() {
		if !options.all && runtime.Name != caName {
			continue
		}
		found = true
		if err := coreInstance.PublishCRL(runtime); err != nil {
			a.errorf("CA %s: %v", runtime.Name, err)
			failed++
			continue
		}
		a.printf("Published CRL: %s\n", runtime.Name)
		published++
	}
	if !found {
		if options.all {
			status := coreInstance.LoadStatus()
			for _, failure := range status.Failures {
				name := failure.Name
				if name == "" {
					name = "<unnamed>"
				}
				a.errorf("CA %s was not loaded: %v", name, failure.Err)
			}
			a.errorf("no available CA configurations")
		} else {
			a.errorf("unknown or unavailable CA: %s", caName)
		}
		return 1
	}
	if options.all {
		status := coreInstance.LoadStatus()
		if status.Failed() != 0 {
			for _, failure := range status.Failures {
				name := failure.Name
				if name == "" {
					name = "<unnamed>"
				}
				a.errorf("CA %s was not loaded: %v", name, failure.Err)
			}
			a.errorf("%d of %d CA configuration(s) could not be loaded; published %d CRL(s)",
				status.Failed(), status.Configured, published)
			return 1
		}
		if status.Loaded != status.Configured {
			a.errorf("loaded %d of %d CA configuration(s); published %d CRL(s)",
				status.Loaded, status.Configured, published)
			return 1
		}
	}
	if failed != 0 {
		a.errorf("%d CRL(s) failed", failed)
		return 1
	}
	a.printf("Published %d CRL(s)\n", published)
	return 0
}

type caOCSPOptions struct {
	caName     optionValue
	caID       optionValue
	subject    optionValue
	days       optionValue
	signerHash optionValue
	serial     optionValue
	outPath    optionValue
}

func caOCSPOptionSpecs(options *caOCSPOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
		valueSpec("--subject", &options.subject),
		valueSpec("--days", &options.days),
		valueSpec("--ocsp-signer-hash-algorithm", &options.signerHash),
		valueSpec("--serial", &options.serial),
		valueSpec("--out", &options.outPath),
	}
}

func (a *app) caOCSPRenew(options *caOCSPOptions) int {
	// Zero selects the builder's default lifetime, capped to the issuer's
	// remaining validity; an explicit --days value must fit inside it.
	var validityDays uint32
	if options.days.given {
		value, ok := parseValidityDays(options.days.text)
		if !ok {
			a.errorf("invalid --days: %s", options.days.text)
			return 1
		}
		validityDays = value
	}
	var serial []byte
	if options.serial.given {
		value, ok := parseSerialText(options.serial.text)
		if !ok {
			a.errorf("invalid --serial: %s", options.serial.text)
			return 1
		}
		serial = value
	}
	digest := x509util.SHA384
	digestGiven := options.signerHash.given
	if digestGiven {
		parsed, err := x509util.ParseDigest(options.signerHash.text)
		if err != nil {
			a.errorf("invalid --ocsp-signer-hash-algorithm: %s", options.signerHash.text)
			return 1
		}
		digest = parsed
	}
	a.warnDeprecatedDigest(digest, "--ocsp-signer-hash-algorithm")

	context, ok := a.contextInit(false)
	if !ok {
		return 1
	}
	defer context.close()

	caName, ok := a.caSelectionResolve(context.store, options.caName, options.caID, false)
	if !ok {
		return 1
	}
	configuration, err := context.store.GetCAConfig(caName)
	if errors.Is(err, store.ErrNotFound) {
		a.errorf("unknown issuer CA: %s", caName)
		return 1
	}
	if err != nil {
		a.errorf("cannot load issuer CA configuration: %s", caName)
		return 1
	}
	if configuration.Name == "" || configuration.HSMProvider == "" ||
		configuration.TokenLabel == "" || configuration.PIN == "" ||
		configuration.KeyLabel == "" || len(configuration.CACert) == 0 ||
		configuration.OCSPSignerTokenLabel == "" || configuration.OCSPSignerPIN == "" ||
		configuration.OCSPSignerKeyLabel == "" {
		a.errorf("issuer CA %s has an incomplete configuration", caName)
		return 1
	}
	if len(serial) != 0 && !a.explicitSerialAvailable(context.store, configuration, serial) {
		return 1
	}
	if !digestGiven {
		parsed, err := x509util.ParseDigest(configuration.OCSPSignerDigest)
		if err != nil {
			digestText := configuration.OCSPSignerDigest
			if digestText == "" {
				digestText = "<unset>"
			}
			a.errorf("CA %s has an invalid OCSP signer digest: %s", configuration.Name, digestText)
			return 1
		}
		digest = parsed
	}
	a.warnDeprecatedDigest(digest, "the stored OCSP signer digest")

	caKey, signerKey := caConfigKeys(configuration)
	certificate, ok := a.generateOCSPSignerCertificate(context.cfg, &ocspSignerOptions{
		caName:            configuration.Name,
		issuerCertificate: configuration.CACert,
		issuerKey:         caKey,
		signerKey:         signerKey,
		digest:            digest,
		subject:           options.subject.text,
		validityDays:      validityDays,
		serial:            serial,
	})
	if !ok {
		a.errorf("cannot generate the OCSP signing certificate for CA %s", configuration.Name)
		return 1
	}
	previousSignerCert := configuration.OCSPSignerCert
	previousDigest := configuration.OCSPSignerDigest
	configuration.OCSPSignerCert = certificate
	if digestGiven {
		// Keep the stored hash algorithm in sync so a later 'ca update' or
		// 'ca ocsp-renew' without the flag reuses it instead of the default.
		configuration.OCSPSignerDigest = digest.String()
	}
	recorded, ok := a.recordIssuedCertificate(context.store, configuration.Name,
		configuration.CACert, configuration.OCSPSignerCert)
	if !ok {
		return 1
	}
	rollbackRecord := func() {
		if recorded != nil {
			if err := context.store.DeleteCertificate(recorded.caID, recorded.serial); err != nil {
				a.warnf("cannot remove the certificate record left by the failed renewal")
			}
		}
	}
	// Commit the store before writing --out, so a failed update cannot leave a
	// file with the new certificate that the store never adopted.  A failed
	// --out write restores the previous configuration and record instead.
	err = context.store.UpdateCAConfig(configuration)
	if err != nil {
		rollbackRecord()
	}
	if errors.Is(err, store.ErrNotFound) {
		a.errorf("unknown issuer CA: %s", caName)
		return 1
	}
	if err != nil {
		a.errorf("cannot update the CA configuration: %s", caName)
		return 1
	}
	if options.outPath.given && !a.writeFileOrReport(options.outPath.text, configuration.OCSPSignerCert) {
		configuration.OCSPSignerCert = previousSignerCert
		configuration.OCSPSignerDigest = previousDigest
		if err := context.store.UpdateCAConfig(configuration); err != nil {
			// The store still adopts the renewed signer, so its certificate
			// record must stay: deleting it here would leave ca_config
			// referencing a certificate the store no longer records.
			a.warnf("cannot restore the CA configuration after the failed --out write; the renewed signer certificate remains recorded")
		} else {
			rollbackRecord()
		}
		return 1
	}
	a.printRecordedCertificate(configuration.Name, recorded)
	a.printf("Renewed OCSP signing certificate for CA %s (%d bytes, stored; used on the next OCSP response)\n",
		configuration.Name, len(configuration.OCSPSignerCert))
	return 0
}

// Command entry points.

func cmdCACreate(a *app, args []string, first int) int {
	return runCommand(a, args, first, caCreateOptionSpecs, a.caCreate)
}

func cmdCAImport(a *app, args []string, first int) int {
	return runCommand(a, args, first, caImportOptionSpecs, a.caImport)
}

func cmdCAList(a *app, args []string, first int) int {
	return runSimpleCommand(a, args, first, a.caList)
}

func cmdCAUpdate(a *app, args []string, first int) int {
	return runCommand(a, args, first, caUpdateOptionSpecs, a.caUpdate)
}

func cmdCADelete(a *app, args []string, first int) int {
	return runCommand(a, args, first, caSelectorSpecs, a.caDelete)
}

func cmdCAPublishCRL(a *app, args []string, first int) int {
	return runCommand(a, args, first,
		func(options *caOptions) []optionSpec { return caPublishSpecs(options, false) },
		func(options *caOptions) int { return a.publishCRLs(options, true) })
}

func cmdCAOCSPRenew(a *app, args []string, first int) int {
	return runCommand(a, args, first, caOCSPOptionSpecs, a.caOCSPRenew)
}

func cmdCRLPublish(a *app, args []string, first int) int {
	return runCommand(a, args, first,
		func(options *caOptions) []optionSpec { return caPublishSpecs(options, true) },
		func(options *caOptions) int { return a.publishCRLs(options, false) })
}
