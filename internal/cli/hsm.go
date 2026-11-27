/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/hsm"
	"github.com/ValentinLiu0/anyca/pkg/pkcs11uri"
)

type hsmTokenOptions struct {
	provider optionValue
	token    optionValue
}

type hsmKeyCmdOptions struct {
	keyURI  optionValue
	keyType optionValue
	rsaBits optionValue
	ecCurve optionValue
	newPIN  optionValue
}

// hsmTokenRef holds the token selection and PIN options shared by the HSM
// commands.
type hsmTokenRef struct {
	provider  optionValue
	token     optionValue
	pinSource optionValue
	pinValue  optionValue
}

type hsmPinOptions struct {
	hsmTokenRef
}

type hsmFetchOptions struct {
	hsmTokenRef
	label optionValue
}

type hsmSearchCmdOptions struct {
	hsmTokenRef
	inPath optionValue
}

func hsmTokenRefSpecs(options *hsmTokenRef) []optionSpec {
	return []optionSpec{
		valueSpec("--provider", &options.provider),
		valueSpec("--token", &options.token),
		valueSpec("--pin-source", &options.pinSource),
		valueSpec("--pin-value", &options.pinValue),
	}
}

func hsmTokenSpecs(options *hsmTokenOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--provider", &options.provider),
		valueSpec("--token", &options.token),
	}
}

func hsmPinSpecs(options *hsmPinOptions) []optionSpec {
	return hsmTokenRefSpecs(&options.hsmTokenRef)
}

func hsmFetchSpecs(options *hsmFetchOptions) []optionSpec {
	return append(hsmTokenRefSpecs(&options.hsmTokenRef),
		valueSpec("--label", &options.label))
}

func hsmSearchSpecs(options *hsmSearchCmdOptions) []optionSpec {
	return append([]optionSpec{valueSpec("--in", &options.inPath)},
		hsmTokenRefSpecs(&options.hsmTokenRef)...)
}

func hsmKeySpecs(options *hsmKeyCmdOptions) []optionSpec {
	return []optionSpec{valueSpec("--key-uri", &options.keyURI)}
}

func hsmKeygenSpecs(options *hsmKeyCmdOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--key-uri", &options.keyURI),
		valueSpec("--key-type", &options.keyType),
		valueSpec("--rsa-bits", &options.rsaBits),
		valueSpec("--ec-curve", &options.ecCurve),
	}
}

func hsmPinSetSpecs(options *hsmKeyCmdOptions) []optionSpec {
	return []optionSpec{
		valueSpec("--key-uri", &options.keyURI),
		valueSpec("--new-pin", &options.newPIN),
	}
}

// hsmPinOption resolves --pin-source and --pin-value for the hsm commands.
func (a *app) hsmPinOption(source, value optionValue) (string, bool) {
	if source.given && value.given {
		a.errorf("--pin-source and --pin-value are mutually exclusive")
		return "", false
	}
	if value.given {
		return value.text, true
	}
	if !source.given {
		return "", true
	}
	pin, err := pkcs11uri.ReadPINFile(source.text)
	if err != nil {
		a.errorf("%v", err)
		return "", false
	}
	return pin, true
}

func (a *app) hsmList() int {
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	if len(cfg.HSMProviders) == 0 {
		a.printf("No HSM providers are configured.\n")
	}
	for index := range cfg.HSMProviders {
		provider := &cfg.HSMProviders[index]
		if index != 0 {
			a.printf("\n")
		}
		a.printf("HSM provider %s\n", orUnset(provider.Name))
		a.printf("  library: %s\n", orUnset(provider.Library))
		a.printf("  model: %s\n", orUnset(provider.Model))
		a.printf("  serial: %s\n", orUnset(provider.Serial))
	}
	return 0
}

func (a *app) hsmTokenInfo(options *hsmTokenOptions) int {
	if !a.requireOption(options.provider.text, "--provider") ||
		!a.requireOption(options.token.text, "--token") {
		return 1
	}
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	provider := cfg.FindHSMProvider(options.provider.text)
	if provider == nil {
		a.errorf("unknown HSM provider: %s", options.provider.text)
		return 1
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openProvider(provider.Name, options.token.text, "")
	if !ok {
		return 1
	}
	moduleInfo, err := token.ModuleInfo()
	if err != nil {
		a.hsmLog("hsm_module_get_info", err)
		return 1
	}
	tokenInfo, err := token.TokenInfo()
	if err != nil {
		a.hsmLog("hsm_get_token_info", err)
		return 1
	}
	a.printf("Provider: %s\n", provider.Name)
	a.printf("  library: %s\n", orUnset(provider.Library))
	a.printf("  module: %s %s (Cryptoki %d.%d, library %d.%d)\n",
		moduleInfo.Manufacturer, moduleInfo.Description,
		moduleInfo.CryptokiMajor, moduleInfo.CryptokiMinor,
		moduleInfo.LibraryMajor, moduleInfo.LibraryMinor)
	a.printf("Token: %s\n", tokenInfo.Label)
	a.printf("  manufacturer: %s\n", tokenInfo.Manufacturer)
	a.printf("  model: %s\n", tokenInfo.Model)
	a.printf("  serial: %s\n", tokenInfo.Serial)
	a.printf("  flags: 0x%x\n", tokenInfo.Flags)
	loggedIn := "no"
	if tokenInfo.LoggedIn {
		loggedIn = "yes"
	}
	a.printf("  logged in: %s\n", loggedIn)
	a.printf("  sessions: %d\n", tokenInfo.SessionCount)
	return 0
}

func (a *app) hsmKeyInfo(options *hsmKeyCmdOptions) int {
	if !a.requireOption(options.keyURI.text, "--key-uri") {
		return 1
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
	if cfg.FindHSMProvider(key.provider) == nil {
		a.errorf("unknown HSM provider: %s", key.provider)
		return 1
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openKey(key)
	if !ok {
		return 1
	}
	info, err := token.PublicKey(key.label)
	if err != nil {
		a.hsmLog("hsm_get_public_key", err)
		return 1
	}
	a.printf("Key: %s\n", key.label)
	a.printf("  provider: %s\n", key.provider)
	a.printf("  token: %s\n", key.token)
	switch info.Type {
	case hsm.KeyRSA:
		bits := info.RSABits
		if public, ok := info.Public.(*rsa.PublicKey); ok {
			bits = public.N.BitLen()
		}
		a.printf("  type: RSA\n")
		a.printf("  bits: %d\n", bits)
	case hsm.KeyMLDSA:
		length := 0
		if public, ok := info.Public.(*mldsa.PublicKey); ok {
			length = len(public.Bytes())
		}
		a.printf("  type: ML-DSA\n")
		a.printf("  parameter-set: %s\n", info.ParameterSet.Label())
		a.printf("  public-key: %d bytes\n", length)
	default:
		length := 0
		if public, ok := info.Public.(*ecdsa.PublicKey); ok {
			if encoded, err := public.Bytes(); err == nil {
				length = len(encoded)
			}
		}
		a.printf("  type: EC\n")
		a.printf("  curve: %s\n", info.Curve.Name())
		a.printf("  point: %d bytes\n", length)
	}
	return 0
}

func (a *app) sortKeyObjects(objects []hsm.KeyObject) {
	sort.Slice(objects, func(i, j int) bool {
		if objects[i].Label != objects[j].Label {
			return objects[i].Label < objects[j].Label
		}
		return objects[i].Private && !objects[j].Private
	})
}

func keyAlgorithm(key hsm.KeyObject, objects []hsm.KeyObject) string {
	if key.Type == hsm.KeyRSA && key.RSABits == 0 {
		for index := range objects {
			if objects[index].Label == key.Label && objects[index].Type == key.Type &&
				objects[index].RSABits > 0 {
				key.RSABits = objects[index].RSABits
				break
			}
		}
	}
	if key.Type == hsm.KeyEC && len(key.ECParams) == 0 {
		for index := range objects {
			if objects[index].Label == key.Label && objects[index].Type == key.Type &&
				len(objects[index].ECParams) > 0 {
				key.ECParams = objects[index].ECParams
				break
			}
		}
	}
	return key.AlgorithmLabel()
}

func (a *app) printKeyObject(provider, token string, key hsm.KeyObject, objects []hsm.KeyObject) {
	uri := pkcs11uri.Build(provider, token, key.Label, "", "")
	a.printf("Key: %s\n", key.Label)
	a.printf("  algorithm: %s\n", keyAlgorithm(key, objects))
	kind := "public"
	if key.Private {
		kind = "private"
	}
	a.printf("  type: %s\n", kind)
	a.printf("  uri: %s\n", uri)
}

func (a *app) hsmKeyList(options *hsmPinOptions) int {
	if !a.requireOption(options.provider.text, "--provider") ||
		!a.requireOption(options.token.text, "--token") {
		return 1
	}
	pin, ok := a.hsmPinOption(options.pinSource, options.pinValue)
	if !ok {
		return 1
	}
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	provider := cfg.FindHSMProvider(options.provider.text)
	if provider == nil {
		a.errorf("unknown HSM provider: %s", options.provider.text)
		return 1
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openProvider(provider.Name, options.token.text, pin)
	if !ok {
		return 1
	}
	objects, err := token.ListKeyObjects()
	if err != nil {
		a.hsmLog("hsm_list_key_objects", err)
		return 1
	}
	a.sortKeyObjects(objects)
	if len(objects) == 0 {
		a.printf("No keys found in token %s.\n", options.token.text)
	}
	for index := range objects {
		if index != 0 {
			a.printf("\n")
		}
		a.printKeyObject(provider.Name, options.token.text, objects[index], objects)
	}
	return 0
}

func (a *app) hsmFetchURI(options *hsmFetchOptions) int {
	if !a.requireOption(options.provider.text, "--provider") ||
		!a.requireOption(options.token.text, "--token") ||
		!a.requireOption(options.label.text, "--label") {
		return 1
	}
	if options.pinSource.given && options.pinValue.given {
		a.errorf("--pin-source and --pin-value are mutually exclusive")
		return 1
	}
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	provider := cfg.FindHSMProvider(options.provider.text)
	if provider == nil {
		a.errorf("unknown HSM provider: %s", options.provider.text)
		return 1
	}
	uri := pkcs11uri.Build(provider.Name, options.token.text, options.label.text,
		options.pinSource.text, options.pinValue.text)
	a.printf("%s\n", uri)
	return 0
}

func (a *app) hsmSearchKey(options *hsmSearchCmdOptions) int {
	if !a.requireOption(options.inPath.text, "--in") ||
		!a.requireOption(options.provider.text, "--provider") ||
		!a.requireOption(options.token.text, "--token") {
		return 1
	}
	pin, ok := a.hsmPinOption(options.pinSource, options.pinValue)
	if !ok {
		return 1
	}
	data, ok := a.readFileOrReport(options.inPath.text)
	if !ok {
		return 1
	}
	target, err := loadSearchPublicKeyData(data)
	if err != nil {
		a.errorf("%s is not a DER or PEM certificate, certificate request or public key",
			options.inPath.text)
		return 1
	}
	cfg, err := a.loadConfig()
	if err != nil {
		a.errorf("cannot load configuration: %v", err)
		return 1
	}
	provider := cfg.FindHSMProvider(options.provider.text)
	if provider == nil {
		a.errorf("unknown HSM provider: %s", options.provider.text)
		return 1
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openProvider(provider.Name, options.token.text, pin)
	if !ok {
		return 1
	}
	objects, err := token.ListKeyObjects()
	if err != nil {
		a.hsmLog("hsm_list_key_objects", err)
		return 1
	}
	a.sortKeyObjects(objects)
	matched := make([]bool, len(objects))
	for index := range objects {
		seen := false
		for previous := 0; previous < index; previous++ {
			if objects[previous].Label == objects[index].Label {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		info, err := token.PublicKey(objects[index].Label)
		if err == nil {
			if hsm.EqualPublicKey(info.Public, target) {
				for other := range objects {
					if objects[other].Label == objects[index].Label {
						matched[other] = true
					}
				}
			}
			continue
		}
		if !errors.Is(err, hsm.ErrObjectNotFound) {
			a.hsmLog("hsm_get_public_key", err)
		}
	}
	found := false
	for index := range objects {
		if !matched[index] {
			continue
		}
		if found {
			a.printf("\n")
		}
		a.printKeyObject(provider.Name, options.token.text, objects[index], objects)
		found = true
	}
	if !found {
		a.printf("No matching key found.\n")
	}
	if pin == "" {
		a.warnf("no PIN supplied; matching private keys were not searched (use --pin-source or --pin-value)")
	}
	return 0
}

func (a *app) hsmKeygen(options *hsmKeyCmdOptions) int {
	if !a.requireOption(options.keyURI.text, "--key-uri") {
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
	if _, _, ok := hsm.ParseKeyTypeAndParameter(strings.ToLower(keyType)); !ok {
		a.errorf("invalid --key-type: %s", keyType)
		return 1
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
	if !a.generateKeyPair(cfg, key, keyType, rsaBits, ecCurve) {
		a.errorf("cannot generate the key pair")
		return 1
	}
	switch strings.ToLower(keyType) {
	case "rsa":
		a.printf("Generated RSA key pair: %s (%d bits, provider %s, token %s)\n",
			key.label, rsaBits, key.provider, key.token)
	case "ec":
		a.printf("Generated EC key pair: %s (curve %s, provider %s, token %s)\n",
			key.label, ecCurve, key.provider, key.token)
	default:
		a.printf("Generated ML-DSA key pair: %s (%s, provider %s, token %s)\n",
			key.label, keyType, key.provider, key.token)
	}
	return 0
}

func (a *app) hsmKeydel(options *hsmKeyCmdOptions) int {
	if !a.requireOption(options.keyURI.text, "--key-uri") {
		return 1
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
	if !a.deleteKeyPair(cfg, key) {
		a.errorf("cannot delete the key pair")
		return 1
	}
	a.printf("Deleted key pair: %s (provider %s, token %s)\n", key.label, key.provider, key.token)
	return 0
}

func (a *app) hsmPinSet(options *hsmKeyCmdOptions) int {
	if !a.requireOption(options.keyURI.text, "--key-uri") ||
		!a.requireOption(options.newPIN.text, "--new-pin") {
		return 1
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
	if cfg.FindHSMProvider(key.provider) == nil {
		a.errorf("unknown HSM provider: %s", key.provider)
		return 1
	}
	sessions := a.newHSMSessions(cfg)
	defer sessions.close()
	token, ok := sessions.openKey(key)
	if !ok {
		return 1
	}
	if err := token.SetPIN(key.pin, options.newPIN.text); err != nil {
		a.hsmLog("hsm_token_set_pin", err)
		return 1
	}
	a.printf("Changed user PIN: token %s (provider %s)\n", key.token, key.provider)
	a.warnf("stored CA configurations still contain the previous PIN; update pin/pin_source for every CA using token %q before restarting the server", key.token)
	return 0
}

func publicKeyFromDER(data []byte) (crypto.PublicKey, error) {
	if certificate, err := x509.ParseCertificate(data); err == nil {
		return certificate.PublicKey, nil
	}
	if request, err := cert.ParseRequest(data); err == nil {
		return request.PublicKey, nil
	}
	if key, err := x509.ParsePKIXPublicKey(data); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported DER data")
}

func publicKeyFromPEM(block *pem.Block) (crypto.PublicKey, error) {
	switch block.Type {
	case "CERTIFICATE":
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return certificate.PublicKey, nil
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		request, err := cert.ParseRequest(block.Bytes)
		if err != nil {
			return nil, err
		}
		return request.PublicKey, nil
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	}
	return nil, errors.New("unsupported PEM block")
}

// loadSearchPublicKeyData parses certificate, CSR or SPKI data from memory.
func loadSearchPublicKeyData(data []byte) (crypto.PublicKey, error) {
	if key, err := publicKeyFromDER(data); err == nil {
		return key, nil
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if key, err := publicKeyFromPEM(block); err == nil {
			return key, nil
		}
		data = rest
	}
	return nil, fmt.Errorf("unsupported key file")
}

// Command entry points.

func cmdHSMList(a *app, args []string, first int) int {
	return runSimpleCommand(a, args, first, a.hsmList)
}

func cmdHSMTokenInfo(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmTokenSpecs, a.hsmTokenInfo)
}

func cmdHSMKeyList(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmPinSpecs, a.hsmKeyList)
}

func cmdHSMKeyInfo(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmKeySpecs, a.hsmKeyInfo)
}

func cmdHSMFetchURI(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmFetchSpecs, a.hsmFetchURI)
}

func cmdHSMSearchKey(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmSearchSpecs, a.hsmSearchKey)
}

func cmdHSMKeygen(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmKeygenSpecs, a.hsmKeygen)
}

func cmdHSMKeydel(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmKeySpecs, a.hsmKeydel)
}

func cmdHSMPinSet(a *app, args []string, first int) int {
	return runCommand(a, args, first, hsmPinSetSpecs, a.hsmPinSet)
}
