/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"errors"
	"strings"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

type certTargetOptions struct {
	caName   optionValue
	caID     optionValue
	serial   optionValue
	inPath   optionValue
	notAfter optionValue
	add      bool
	delete   bool
}

type certRevokeCmdOptions struct {
	caName    optionValue
	caID      optionValue
	serial    optionValue
	inPath    optionValue
	revokedAt optionValue
	reason    optionValue
	add       bool
	delete    bool
}

type certListCmdOptions struct {
	caName     optionValue
	caID       optionValue
	limit      optionValue
	revocation bool
}

type certIssueCmdOptions struct {
	caName             optionValue
	caID               optionValue
	inPath             optionValue
	basic              bool
	isCA               optionValue
	pathLength         optionValue
	certificateProfile optionValue
	digest             optionValue
	days               optionValue
	serial             optionValue
	outPath            optionValue
	noAKI              bool
	noSKI              bool
}

type certRootOptions struct {
	subject            optionValue
	keyURI             optionValue
	certificateProfile optionValue
	isCA               optionValue
	pathLength         optionValue
	days               optionValue
	digest             optionValue
	serial             optionValue
	outPath            optionValue
}

func certTargetSpecs(options *certTargetOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
		valueSpec("--serial", &options.serial),
		valueSpec("--in", &options.inPath),
		valueSpec("--not-after", &options.notAfter),
		boolSpec("--add", &options.add),
		boolSpec("--delete", &options.delete),
	}
}

func certRevokeSpecs(options *certRevokeCmdOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
		valueSpec("--serial", &options.serial),
		valueSpec("--in", &options.inPath),
		valueSpec("--revoked-at", &options.revokedAt),
		valueSpec("--reason", &options.reason),
		boolSpec("--add", &options.add),
		boolSpec("--delete", &options.delete),
	}
}

func certListSpecs(options *certListCmdOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
		valueSpec("--n", &options.limit),
		boolSpec("--revocation", &options.revocation),
	}
}

func certIssueSpecs(options *certIssueCmdOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--ca-name", &options.caName),
		valueSpec("--ca-id", &options.caID),
		valueSpec("--in", &options.inPath),
		boolSpec("--basic", &options.basic),
		valueSpec("--is-ca", &options.isCA),
		valueSpec("--path-length", &options.pathLength),
		valueSpec("--certificate-profile", &options.certificateProfile),
		valueSpec("--digest", &options.digest),
		valueSpec("--days", &options.days),
		valueSpec("--serial", &options.serial),
		valueSpec("--out", &options.outPath),
		boolSpec("--no-aki", &options.noAKI),
		boolSpec("--no-ski", &options.noSKI),
	}
}

func certRootSpecs(options *certRootOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--subject", &options.subject),
		valueSpec("--key-uri", &options.keyURI),
		valueSpec("--certificate-profile", &options.certificateProfile),
		valueSpec("--is-ca", &options.isCA),
		valueSpec("--path-length", &options.pathLength),
		valueSpec("--days", &options.days),
		valueSpec("--digest", &options.digest),
		valueSpec("--serial", &options.serial),
		valueSpec("--out", &options.outPath),
	}
}

type certTarget struct {
	loaded   *loadedCA
	serial   []byte
	notAfter int64
}

func (a *app) resolveTarget(context *commandContext, selectorName, selectorID,
	serial, inPath, notAfter optionValue) (*certTarget, bool) {
	if selectorName.given && selectorID.given {
		a.errorf("--ca-name and --ca-id are mutually exclusive")
		return nil, false
	}
	target := &certTarget{}
	if inPath.given {
		certificate, ok := a.loadCertificateFileReport(inPath.text)
		if !ok {
			return nil, false
		}
		target.serial = ca.CertificateSerial(certificate)
		target.notAfter = ca.CertificateNotAfter(certificate)
		if selectorName.given || selectorID.given {
			target.loaded = a.selectLoadedCA(context, selectorName, selectorID)
			if target.loaded == nil {
				return nil, false
			}
			if !target.loaded.ca.IsIssuerOf(certificate) {
				a.errorf("CA %s did not issue this certificate", target.loaded.name)
				return nil, false
			}
		} else {
			target.loaded = a.matchCA(context, certificate)
			if target.loaded == nil {
				return nil, false
			}
		}
		if serial.given {
			given, ok := parseSerialText(serial.text)
			if !ok {
				a.errorf("invalid serial: %s", serial.text)
				return nil, false
			}
			if !bytes.Equal(given, target.serial) {
				a.errorf("--serial does not match the certificate")
				return nil, false
			}
		}
	} else {
		if (!selectorName.given && !selectorID.given) || !serial.given {
			a.errorf("--ca-name or --ca-id and --serial are required without --in")
			return nil, false
		}
		target.loaded = a.selectLoadedCA(context, selectorName, selectorID)
		if target.loaded == nil {
			return nil, false
		}
		given, ok := parseSerialText(serial.text)
		if !ok {
			a.errorf("invalid serial: %s", serial.text)
			return nil, false
		}
		target.serial = given
	}
	if notAfter.given {
		value, ok := parseInt64(notAfter.text)
		if !ok || value < 0 {
			a.errorf("invalid --not-after: %s", notAfter.text)
			return nil, false
		}
		target.notAfter = value
	}
	return target, true
}

func (a *app) requireAction(add, delete bool) bool {
	if add == delete {
		a.errorf("exactly one of --add or --delete is required")
		return false
	}
	return true
}

func (a *app) certRecord(options *certTargetOptions) int {
	if !a.requireAction(options.add, options.delete) {
		return 1
	}
	if options.delete && options.notAfter.given {
		a.errorf("--not-after is only valid with --add")
		return 1
	}
	context, ok := a.contextInit(true)
	if !ok {
		return 1
	}
	defer context.close()
	target, ok := a.resolveTarget(context, options.caName, options.caID,
		options.serial, options.inPath, options.notAfter)
	if !ok {
		return 1
	}
	serialText := bytesToHex(target.serial)
	if options.add {
		err := context.store.AddCertificate(target.loaded.storeID, store.Certificate{
			Serial:   target.serial,
			NotAfter: target.notAfter,
		})
		if errors.Is(err, store.ErrDuplicate) {
			a.errorf("certificate is already recorded")
			return 1
		}
		if err != nil {
			a.errorf("cannot record the certificate")
			return 1
		}
		a.printf("Recorded certificate: CA %s (id %d), serial %s, notAfter %d\n",
			target.loaded.name, target.loaded.storeID, serialText, target.notAfter)
		return 0
	}
	err := context.store.DeleteCertificate(target.loaded.storeID, target.serial)
	if errors.Is(err, store.ErrNotFound) {
		a.errorf("certificate record not found")
		return 1
	}
	if errors.Is(err, store.ErrConflict) {
		a.errorf("certificate is still revoked; delete the revocation record first")
		return 1
	}
	if err != nil {
		a.errorf("cannot delete the certificate record")
		return 1
	}
	a.printf("Deleted certificate record: CA %s (id %d), serial %s\n",
		target.loaded.name, target.loaded.storeID, serialText)
	return 0
}

func (a *app) certRevoke(options *certRevokeCmdOptions) int {
	if !a.requireAction(options.add, options.delete) {
		return 1
	}
	if options.delete && (options.revokedAt.given || options.reason.given) {
		a.errorf("--revoked-at and --reason are only valid with --add")
		return 1
	}
	context, ok := a.contextInit(true)
	if !ok {
		return 1
	}
	defer context.close()
	target, ok := a.resolveTarget(context, options.caName, options.caID,
		options.serial, options.inPath, optionValue{})
	if !ok {
		return 1
	}
	serialText := bytesToHex(target.serial)
	if options.delete {
		err := context.store.DeleteRevocation(target.loaded.storeID, target.serial)
		if errors.Is(err, store.ErrNotFound) {
			a.errorf("certificate is not revoked")
			return 1
		}
		if err != nil {
			a.errorf("cannot delete the revocation record")
			return 1
		}
		a.printf("Deleted revocation record: CA %s (id %d), serial %s\n",
			target.loaded.name, target.loaded.storeID, serialText)
		return 0
	}

	revokedAt := time.Now().Unix()
	if revokedAt <= 0 {
		a.errorf("cannot read the current time")
		return 1
	}
	if options.revokedAt.given {
		value, ok := parseInt64(options.revokedAt.text)
		if !ok || value <= 0 {
			a.errorf("invalid --revoked-at: %s", options.revokedAt.text)
			return 1
		}
		revokedAt = value
	}
	reason := 0
	if options.reason.given {
		value, ok := parseInt64(options.reason.text)
		if !ok || value < 0 || value > 10 || value == 7 || value == 8 {
			a.errorf("invalid --reason: %s", options.reason.text)
			return 1
		}
		reason = int(value)
	}

	_, err := context.store.GetCertificate(target.loaded.storeID, target.serial)
	if errors.Is(err, store.ErrNotFound) {
		a.warnf("certificate is not recorded; adding a placeholder record")
		err = context.store.AddCertificate(target.loaded.storeID, store.Certificate{
			Serial:   target.serial,
			NotAfter: target.notAfter,
		})
		if err != nil && !errors.Is(err, store.ErrDuplicate) {
			a.errorf("cannot add the placeholder record")
			return 1
		}
	} else if err != nil {
		a.errorf("cannot query the certificate")
		return 1
	}

	err = context.store.AddRevocation(target.loaded.storeID, store.Revocation{
		Serial:    target.serial,
		RevokedAt: revokedAt,
		Reason:    reason,
	})
	if errors.Is(err, store.ErrDuplicate) {
		a.errorf("certificate is already revoked")
		return 1
	}
	if err != nil {
		a.errorf("cannot record the revocation")
		return 1
	}
	a.printf("Revoked certificate: CA %s (id %d), serial %s, revokedAt %d, reason %d\n",
		target.loaded.name, target.loaded.storeID, serialText, revokedAt, reason)
	return 0
}

func findRevocation(revocations []store.Revocation, serial []byte) *store.Revocation {
	for index := range revocations {
		if bytes.Equal(revocations[index].Serial, serial) {
			return &revocations[index]
		}
	}
	return nil
}

func (a *app) certList(options *certListCmdOptions) int {
	if !options.caName.given && !options.caID.given {
		a.errorf("--ca-name or --ca-id is required")
		return 1
	}
	if options.caName.given && options.caID.given {
		a.errorf("--ca-name and --ca-id are mutually exclusive")
		return 1
	}
	var limit int64
	if options.limit.given {
		value, ok := parseInt64(options.limit.text)
		if !ok || value <= 0 {
			a.errorf("invalid --n: %s", options.limit.text)
			return 1
		}
		limit = value
	}
	context, ok := a.contextInit(true)
	if !ok {
		return 1
	}
	defer context.close()
	loaded := a.selectLoadedCA(context, options.caName, options.caID)
	if loaded == nil {
		return 1
	}
	if options.revocation {
		records, err := context.store.ListRevocations(loaded.storeID, limit)
		if err != nil {
			a.errorf("cannot list revocations")
			return 1
		}
		for index := range records {
			a.printf("Revocation: CA %s (id %d), serial %s, revokedAt %d, reason %d\n",
				loaded.name, loaded.storeID, bytesToHex(records[index].Serial),
				records[index].RevokedAt, records[index].Reason)
		}
		return 0
	}
	records, err := context.store.ListCertificates(loaded.storeID, limit)
	if err != nil {
		a.errorf("cannot list certificates")
		return 1
	}
	revocations, err := context.store.ListRevocations(loaded.storeID, 0)
	if err != nil {
		a.errorf("cannot list revocations")
		return 1
	}
	for index := range records {
		revocation := findRevocation(revocations, records[index].Serial)
		if revocation != nil {
			a.printf("Certificate: CA %s (id %d), serial %s, notAfter %d, revokedAt %d, reason %d\n",
				loaded.name, loaded.storeID, bytesToHex(records[index].Serial),
				records[index].NotAfter, revocation.RevokedAt, revocation.Reason)
		} else {
			a.printf("Certificate: CA %s (id %d), serial %s, notAfter %d\n",
				loaded.name, loaded.storeID, bytesToHex(records[index].Serial),
				records[index].NotAfter)
		}
	}
	return 0
}

func (a *app) issueMode(options *certIssueCmdOptions) bool {
	if !options.basic {
		a.errorf("--basic is required")
		return false
	}
	if !options.isCA.given {
		a.errorf("--is-ca is required with --basic")
		return false
	}
	if !options.certificateProfile.given {
		a.errorf("--certificate-profile is required with --basic")
		return false
	}
	return true
}

func (a *app) certIssue(options *certIssueCmdOptions) int {
	if !a.requireOption(options.inPath.text, "--in") ||
		!a.requireOption(options.outPath.text, "--out") {
		return 1
	}
	if !a.issueMode(options) {
		return 1
	}
	isCA := false
	hasPathLength := false
	var pathLength uint32
	value, ok := parseBoolText(options.isCA.text)
	if !ok {
		a.errorf("invalid --is-ca: %s", options.isCA.text)
		return 1
	}
	isCA = value
	if options.pathLength.given {
		if strings.EqualFold(options.pathLength.text, "none") {
			hasPathLength = false
		} else {
			parsed, ok := parseUint32Optional(options.pathLength.text)
			if !ok {
				a.errorf("invalid --path-length: %s", options.pathLength.text)
				return 1
			}
			pathLength = parsed
			hasPathLength = true
		}
	}
	if hasPathLength && !isCA {
		a.errorf("--path-length requires --is-ca true")
		return 1
	}
	digest := x509util.SHA384
	if options.digest.given {
		parsed, err := x509util.ParseDigest(options.digest.text)
		if err != nil {
			a.errorf("invalid --digest: %s", options.digest.text)
			return 1
		}
		digest = parsed
	}
	a.warnDeprecatedDigest(digest, "--digest")
	// Zero selects the builder's default lifetime, which is capped to the
	// issuer's remaining validity.  An explicit --days value must fit inside
	// the issuer validity or issuance is rejected.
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
	if configuration.HSMProvider == "" || configuration.TokenLabel == "" ||
		configuration.PIN == "" || configuration.KeyLabel == "" ||
		len(configuration.CACert) == 0 {
		a.errorf("issuer CA %s has an incomplete configuration", caName)
		return 1
	}
	if len(serial) != 0 && !a.explicitSerialAvailable(context.store, configuration, serial) {
		return 1
	}
	request, err := cert.LoadRequest(options.inPath.text)
	if err != nil {
		a.errorf("cannot load or verify the certificate request: %s", options.inPath.text)
		return 1
	}
	caKey, _ := caConfigKeys(configuration)
	certificate, ok := a.issueCertificate(context.cfg, &certificateOptions{
		issuerCertificate:  configuration.CACert,
		issuerKey:          caKey,
		request:            request,
		isCA:               isCA,
		hasPathLength:      hasPathLength,
		pathLength:         pathLength,
		certificateProfile: options.certificateProfile.text,
		addAKI:             !options.noAKI,
		addSKI:             !options.noSKI,
		digest:             digest,
		serial:             serial,
		validityDays:       validityDays,
	})
	if !ok {
		a.errorf("cannot issue the certificate")
		return 1
	}
	recorded, ok := a.recordIssuedCertificate(context.store, configuration.Name,
		configuration.CACert, certificate)
	if !ok {
		return 1
	}
	if !a.writeFileOrReport(options.outPath.text, certificate) {
		if err := context.store.DeleteCertificate(recorded.caID, recorded.serial); err != nil {
			a.warnf("cannot remove the certificate record left by the failed write")
		}
		return 1
	}
	a.printRecordedCertificate(configuration.Name, recorded)
	a.printf("Issued certificate: %s (%d bytes)\n", options.outPath.text, len(certificate))
	return 0
}

// explicitSerialAvailable reports whether an explicit serial is unused by the
// CA's current identity.  Recording over an existing serial would replace the
// certificate record and could make a revoked certificate good again.
func (a *app) explicitSerialAvailable(database *store.Store,
	configuration *store.CAConfig, serial []byte) bool {
	identity, err := ca.ParseIdentity(configuration.CACert, configuration.Name)
	if err != nil {
		a.errorf("cannot parse the issuer certificate of CA %s: %v", configuration.Name, err)
		return false
	}
	hash := identity.SPKIHash()
	records, err := database.ListCAs()
	if err != nil {
		a.errorf("cannot list CA identities")
		return false
	}
	for index := range records {
		record := &records[index]
		if record.Name != configuration.Name || !bytes.Equal(record.KeyHash[:], hash[:]) {
			continue
		}
		exists, err := database.CertificateExists(record.ID, serial)
		if err != nil {
			a.errorf("cannot check for an existing certificate record")
			return false
		}
		if exists {
			a.errorf("serial %s is already recorded for CA %s; choose another serial",
				bytesToHex(serial), configuration.Name)
			return false
		}
		return true
	}
	return true
}

func (a *app) certNewRoot(options *certRootOptions) int {
	if !a.requireOption(options.subject.text, "--subject") ||
		!a.requireOption(options.keyURI.text, "--key-uri") ||
		!a.requireOption(options.certificateProfile.text, "--certificate-profile") ||
		!a.requireOption(options.outPath.text, "--out") {
		return 1
	}
	digest := x509util.SHA384
	if options.digest.given {
		parsed, err := x509util.ParseDigest(options.digest.text)
		if err != nil {
			a.errorf("invalid --digest: %s", options.digest.text)
			return 1
		}
		digest = parsed
	}
	a.warnDeprecatedDigest(digest, "--digest")
	isCA := true
	if options.isCA.given {
		value, ok := parseBoolText(options.isCA.text)
		if !ok {
			a.errorf("invalid --is-ca: %s", options.isCA.text)
			return 1
		}
		isCA = value
	}
	hasPathLength := false
	var pathLength uint32
	if options.pathLength.given {
		if strings.EqualFold(options.pathLength.text, "none") {
			hasPathLength = false
		} else {
			parsed, ok := parseUint32Optional(options.pathLength.text)
			if !ok {
				a.errorf("invalid --path-length: %s", options.pathLength.text)
				return 1
			}
			pathLength = parsed
			hasPathLength = true
		}
	}
	if hasPathLength && !isCA {
		a.errorf("--path-length requires --is-ca true")
		return 1
	}
	validityDays := defaultValidityDays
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
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	key, ok := a.parseURIForCA(cfg, options.keyURI.text, "--key-uri")
	if !ok {
		return 1
	}
	certificate, ok := a.issueCertificate(cfg, &certificateOptions{
		issuerKey:          key,
		subjectKey:         key,
		subject:            options.subject.text,
		certificateProfile: options.certificateProfile.text,
		digest:             digest,
		isCA:               isCA,
		hasPathLength:      hasPathLength,
		pathLength:         pathLength,
		serial:             serial,
		validityDays:       validityDays,
	})
	if !ok {
		a.errorf("cannot generate the root certificate")
		return 1
	}
	if !a.writeFileOrReport(options.outPath.text, certificate) {
		return 1
	}
	a.printf("Generated root certificate: %s (%d bytes)\n", options.outPath.text, len(certificate))
	return 0
}

// Command entry points.

func cmdCertRecord(a *app, args []string, first int) int {
	return runCommand(a, args, first, certTargetSpecs, a.certRecord)
}

func cmdCertRevoke(a *app, args []string, first int) int {
	return runCommand(a, args, first, certRevokeSpecs, a.certRevoke)
}

func cmdCertList(a *app, args []string, first int) int {
	return runCommand(a, args, first, certListSpecs, a.certList)
}

func cmdCertIssue(a *app, args []string, first int) int {
	return runCommand(a, args, first, certIssueSpecs, a.certIssue)
}

func cmdCertNewRoot(a *app, args []string, first int) int {
	return runCommand(a, args, first, certRootSpecs, a.certNewRoot)
}
