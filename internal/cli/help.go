/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"fmt"
	"io"
	"strings"
)

const (
	helpWidth          = 80
	helpOptionWidth    = 32
	helpDescriptionCol = helpOptionWidth + 4
	helpGroupWidth     = 7
	helpCommandWidth   = 12
)

type optionHelp struct {
	option      string
	description string
}

type command struct {
	group   string
	name    string
	summary string
	usage   string
	options []optionHelp
	details string
	run     func(*app, []string, int) int
}

type group struct {
	name    string
	summary string
}

var globalOptions = []optionHelp{
	{"-d, --database <path>", "SQLite database file (required for store commands)"},
	{"-m, --hsm-config <path>", "HSM provider configuration file (required)"},
	{"-p, --profile <path>", "certificate profile file"},
	{"--crl-publish-path <path>", "CRL publish directory"},
	{"--cacerts-publish-path <path>", "CA certificate publish directory"},
	{"-h, --help", "show this help"},
	{"-V, --version", "show the version"},
}

var groups = []group{
	{"ca", "Create and manage CA configurations."},
	{"cert", "Issue, record, revoke and list certificates."},
	{"crl", "Build and publish certificate revocation lists."},
	{"hsm", "Inspect and manage HSM providers, tokens and keys."},
}

var caCreateOptions = []optionHelp{
	{"--name <name>", "CA name (required)"},
	{"--key-uri <uri>", "CA key URI; the key pair is created in this token (required)"},
	{"--ocsp-key-uri <uri>", "OCSP signer key URI; the key pair is created (required)"},
	{"--ocsp-responder-endpoint <name>", "HTTP endpoint, no '/' (required)"},
	{"--subject <dn>", "CA subject (default: CN=<name>)"},
	{"--certificate-profile <name>", "certificate profile supplying key usage and optional policy/template extensions (default: ca)"},
	{"--key-type <rsa|ec|ml-dsa-44|ml-dsa-65|ml-dsa-87>", "generated key type (default: rsa)"},
	{"--rsa-bits <n>", "RSA modulus size, 2048..16384 (default: 3072)"},
	{"--ec-curve <p256|p384|p521>", "EC curve (default: p384)"},
	{"--ocsp-signer-hash-algorithm <alg>", "hash algorithm for the CA and OCSP signing certificates, sha1|sha256|sha384|sha512 (default: sha384)"},
	{"--crl-publish-period-min <n>", "CRL nextUpdate period (default: 10080, 7 days; 0 disables periodic republication)"},
	{"--ocsp-update-period-min <n>", "OCSP nextUpdate period (default: 10)"},
}

var caImportOptions = []optionHelp{
	{"--name <name>", "CA name (required)"},
	{"--key-uri <uri>", "CA private key URI (required)"},
	{"--in <path>", "CA certificate, DER (required)"},
	{"--ocsp-key-uri <uri>", "OCSP signer key URI (required)"},
	{"--ocsp-responder-endpoint <name>", "HTTP endpoint, no '/' (required)"},
	{"--ocsp-signer-hash-algorithm <alg>", "OCSP signing hash algorithm, sha1|sha256|sha384|sha512 (default: sha384)"},
	{"--crl-publish-period-min <n>", "CRL nextUpdate period (default: 10080, 7 days; 0 disables periodic republication)"},
	{"--ocsp-update-period-min <n>", "OCSP nextUpdate period (default: 10)"},
}

var caUpdateOptions = []optionHelp{
	{"--ca-name <name>", "CA to update"},
	{"--ca-id <id>", "CA id from 'ca list'"},
	{"--key-uri <uri>", "replace the CA provider, token, PIN and key label"},
	{"--in <path>", "replace the stored CA certificate, DER"},
	{"--ocsp-key-uri <uri>", "replace the OCSP signer provider, token, PIN and key label"},
	{"--ocsp-signer-hash-algorithm <alg>", "OCSP signing hash algorithm, sha1|sha256|sha384|sha512"},
	{"--crl-publish-period-min <n>", "CRL nextUpdate period in minutes (0 disables periodic republication)"},
	{"--ocsp-update-period-min <n>", "OCSP nextUpdate period in minutes"},
	{"--ocsp-responder-endpoint <name>", "HTTP endpoint, no '/'"},
}

var caSelectorOptions = []optionHelp{
	{"--ca-name <name>", "CA name from the store"},
	{"--ca-id <id>", "CA id from 'ca list'"},
}

var caPublishCRLOptions = []optionHelp{
	{"--ca-name <name>", "publish one CA's CRL"},
	{"--ca-id <id>", "publish the CRL of the CA with this id"},
}

var caOCSPRenewOptions = []optionHelp{
	{"--ca-name <name>", "CA from the store"},
	{"--ca-id <id>", "CA id from 'ca list'"},
	{"--subject <dn>", "subject (default: CN=<CA name> OCSP Signer)"},
	{"--days <n>", "validity days, 1..365000 (default: 3650, capped by the CA; explicit values must fit)"},
	{"--ocsp-signer-hash-algorithm <alg>", "signature hash algorithm (default: the CA's stored value, sha384 when unset)"},
	{"--serial <hex>", "serial, at most 20 bytes (default: random)"},
	{"--out <path>", "also write the DER certificate"},
}

var certIssueOptions = []optionHelp{
	{"--ca-name <name>", "issuing CA from the store"},
	{"--ca-id <id>", "issuing CA id from 'ca list'"},
	{"--in <path>", "PKCS #10 request, DER or PEM (required)"},
	{"--basic", "sign the CSR in basic mode; build extensions from the profile"},
	{"--is-ca <true|false>", "basicConstraints cA (required)"},
	{"--path-length <n|none>", "basicConstraints pathLenConstraint (default: none)"},
	{"--certificate-profile <name>", "certificate profile supplying key usage and optional policy/template extensions (required)"},
	{"--days <n>", "validity days, 1..365000 (default: 3650, capped by the CA; explicit values must fit)"},
	{"--digest <alg>", "signature digest, sha1|sha256|sha384|sha512 (default: sha384)"},
	{"--serial <hex>", "serial, at most 20 bytes (default: random)"},
	{"--out <path>", "output DER certificate (required)"},
	{"--no-aki", "do not add authorityKeyIdentifier"},
	{"--no-ski", "do not add subjectKeyIdentifier"},
}

var certNewRootOptions = []optionHelp{
	{"--subject <dn>", "subject, comma or '/' separated (required)"},
	{"--key-uri <uri>", "HSM key used for the subject and signature (required)"},
	{"--certificate-profile <name>", "certificate profile supplying key usage and optional policy/template extensions (required)"},
	{"--is-ca <true|false>", "basicConstraints cA (default: true)"},
	{"--path-length <n|none>", "basicConstraints pathLenConstraint (default: none)"},
	{"--days <n>", "validity in days, 1..365000 (default: 3650)"},
	{"--digest <alg>", "signature digest, sha1|sha256|sha384|sha512 (default: sha384)"},
	{"--serial <hex>", "serial, at most 20 bytes (default: random)"},
	{"--out <path>", "output DER certificate (required)"},
}

var certRecordOptions = []optionHelp{
	{"--add", "add the certificate record"},
	{"--delete", "delete the certificate record"},
	{"--ca-name <name>", "issuing CA from the store"},
	{"--ca-id <id>", "issuing CA id from 'ca list'"},
	{"--in <path>", "DER certificate; derives the CA, serial and notAfter"},
	{"--serial <hex>", "certificate serial; 0x prefix optional"},
	{"--not-after <time>", "notAfter as Unix time (default: 0, or the value from --in)"},
}

var certRevokeOptions = []optionHelp{
	{"--add", "add the revocation record"},
	{"--delete", "delete the revocation record"},
	{"--ca-name <name>", "issuing CA from the store"},
	{"--ca-id <id>", "issuing CA id from 'ca list'"},
	{"--in <path>", "DER certificate; derives the CA and serial"},
	{"--serial <hex>", "certificate serial; 0x prefix optional"},
	{"--revoked-at <time>", "revocation time as Unix time (default: now)"},
	{"--reason <n>", "RFC 5280 reasonCode, 0..10 except 7 and 8 (default: 0)"},
}

var certListOptions = []optionHelp{
	{"--ca-name <name>", "CA name from the store"},
	{"--ca-id <id>", "CA id from 'ca list'"},
	{"--revocation", "list revocation records instead of certificates"},
	{"--n <count>", "list the most recent <count> records"},
}

var crlPublishOptions = []optionHelp{
	{"--ca-name <name>", "publish one CA's CRL"},
	{"--ca-id <id>", "publish the CRL of the CA with this id"},
	{"--all", "publish every CA's CRL"},
}

var hsmTokenInfoOptions = []optionHelp{
	{"--provider <name>", "hsm_providers entry (required)"},
	{"--token <label>", "token label (required)"},
}

var hsmKeyListOptions = []optionHelp{
	{"--provider <name>", "hsm_providers entry (required)"},
	{"--token <label>", "token label (required)"},
	{"--pin-source <path>", "file with the token user PIN; logs in"},
	{"--pin-value <pin>", "token user PIN; visible in argv"},
}

var hsmFetchURIOptions = []optionHelp{
	{"--provider <name>", "hsm_providers entry (required)"},
	{"--token <label>", "token label (required)"},
	{"--label <key-label>", "CKA_LABEL of the key (required)"},
	{"--pin-source <path>", "add pin-source to the URI"},
	{"--pin-value <pin>", "add pin-value to the URI"},
}

var hsmSearchOptions = []optionHelp{
	{"--in <path>", "DER or PEM certificate, request or public key (required)"},
	{"--provider <name>", "hsm_providers entry (required)"},
	{"--token <label>", "token label (required)"},
	{"--pin-source <path>", "file with the token user PIN; logs in"},
	{"--pin-value <pin>", "token user PIN; visible in argv"},
}

var hsmKeyOptions = []optionHelp{
	{"--key-uri <uri>", "PKCS #11 key URI (required)"},
}

var hsmKeygenOptions = []optionHelp{
	{"--key-uri <uri>", "PKCS #11 key URI; the key pair is created in this token (required)"},
	{"--key-type <rsa|ec|ml-dsa-44|ml-dsa-65|ml-dsa-87>", "key type (default: rsa)"},
	{"--rsa-bits <n>", "RSA modulus size, 2048..16384 (default: 3072)"},
	{"--ec-curve <p256|p384|p521>", "EC curve (default: p384)"},
}

var hsmPinSetOptions = []optionHelp{
	{"--key-uri <uri>", "PKCS #11 key URI supplying provider, token and old PIN (required)"},
	{"--new-pin <pin>", "new token user PIN (required)"},
}

var commands = []command{
	{
		group: "ca", name: "create",
		summary: "Create a self-signed CA and its OCSP signer.",
		usage:   "[options]",
		options: caCreateOptions,
		details: "The key pairs for --key-uri and --ocsp-key-uri are created in their tokens; the object labels must not already exist. The OCSP signing certificate is generated and stored with the CA.",
	},
	{
		group: "ca", name: "import",
		summary: "Import an existing CA certificate and its keys.",
		usage:   "[options]",
		options: caImportOptions,
		details: "The OCSP signing certificate is generated with the CA key and recorded as an issued certificate of the CA. The CA key and the OCSP signer key may use different hsm_providers entries. Use this after 'cert issue' to register a subordinate CA certificate.",
	},
	{
		group: "ca", name: "list",
		summary: "List CA configurations and store identities.",
		details: "Shows the store id and key hash of each CA's current identity, the HSM keys (never PINs), the OCSP signer configuration, the responder endpoint and the publication periods.",
	},
	{
		group: "ca", name: "update",
		summary: "Change one or more fields of a CA configuration.",
		usage:   "(--ca-name <name> | --ca-id <id>) [field options...]",
		options: caUpdateOptions,
		details: "At least one field option is required. --ca-name or --ca-id selects the CA. --in replaces the stored CA certificate; a renewal must keep the CA key and subject, and a certificate that changes either is rejected. To replace the CA key or subject, create a new CA configuration under a different name with 'ca create' or 'ca import'; the existing CA keeps its store identity and records. A running anyca-server reloads the store before its next OCSP response or CRL check.",
	},
	{
		group: "ca", name: "delete",
		summary: "Delete a CA configuration.",
		usage:   "(--ca-name <name> | --ca-id <id>)",
		options: caSelectorOptions,
		details: "Certificate and revocation records in the store are kept.",
	},
	{
		group: "ca", name: "publish-crl",
		summary: "Build, sign and publish one CA's CRL.",
		usage:   "(--ca-name <name> | --ca-id <id>)",
		options: caPublishCRLOptions,
		details: "Writes <crl-publish-path>/<CA-name>/<CA-name>.crl (DER); the CA key must be available in its token.",
	},
	{
		group: "ca", name: "ocsp-renew",
		summary: "Renew a CA's OCSP signing certificate.",
		usage:   "(--ca-name <name> | --ca-id <id>) [options]",
		options: caOCSPRenewOptions,
		details: "The CA key and the OCSP signer key are read from the stored CA configuration; an existing OCSP signing certificate is replaced. The certificate is stored with the CA and recorded as an issued certificate. A running anyca-server uses it on the next OCSP response.",
	},
	{
		group: "cert", name: "issue",
		summary: "Issue a certificate by signing a PKCS #10 request.",
		usage:   "(--ca-name <name> | --ca-id <id>) --in <path> --basic [options]",
		options: certIssueOptions,
		details: "One of --ca-name and --ca-id is required. --basic copies the CSR subject and subjectAltName and requires --is-ca and --certificate-profile; keyUsage and basicConstraints are critical. The certificate profile supplies keyUsage and optional policy, extended key usage and authority information extensions. subjectKeyIdentifier and authorityKeyIdentifier are added unless --no-ski/--no-aki or disabled by the profile switches subject_key_identifier and authority_key_identifier, both true by default; authorityKeyIdentifier needs an issuer certificate. Adding authorityKeyIdentifier to a CA certificate or subjectKeyIdentifier to an end-entity certificate prints a warning. The certificate is written to --out and recorded under the issuing CA in the store.",
	},
	{
		group: "cert", name: "new-root",
		summary: "Generate a self-signed root certificate.",
		usage:   "[options]",
		options: certNewRootOptions,
		details: "Self-signed: --key-uri names both the subject and signing key. The certificate is written to --out and is not registered as a CA; use 'ca create' to create a managed self-signed CA. A profile usage containing keyCertSign requires --is-ca true. The profile switches subject_key_identifier and authority_key_identifier, both true by default, control the key identifier extensions; a self-signed certificate has no authority key identifier. A profile that adds authorityKeyIdentifier to a CA certificate or subjectKeyIdentifier to an end-entity certificate prints a warning.",
	},
	{
		group: "cert", name: "record",
		summary: "Add or delete an issued-certificate record.",
		usage:   "(--add | --delete) [options]",
		options: certRecordOptions,
		details: "Exactly one of --add and --delete is required. Without --in, one of --ca-name or --ca-id, and --serial, are required. With --in, both are optional and derived from the certificate; when also given, they must match it. A revoked record cannot be deleted; delete the revocation first.",
	},
	{
		group: "cert", name: "revoke",
		summary: "Add or delete a certificate revocation.",
		usage:   "(--add | --delete) [options]",
		options: certRevokeOptions,
		details: "Exactly one of --add and --delete is required. Without --in, one of --ca-name or --ca-id, and --serial, are required. With --in, both are optional and derived from the certificate; when also given, they must match it. --add records a placeholder certificate record when the certificate is not recorded; --delete removes the revocation and makes the certificate good again.",
	},
	{
		group: "cert", name: "list",
		summary: "List certificate or revocation records of one CA.",
		usage:   "(--ca-name <name> | --ca-id <id>) [--revocation] [--n <count>]",
		options: certListOptions,
		details: "One of --ca-name and --ca-id is required. Certificate records show their revocation status; --revocation lists revocation records instead.",
	},
	{
		group: "crl", name: "publish",
		summary: "Build, sign and publish CRLs.",
		usage:   "--ca-name <name> | --ca-id <id> | --all",
		options: crlPublishOptions,
		details: "One of --ca-name, --ca-id or --all is required. Writes <crl-publish-path>/<CA-name>/<CA-name>.crl (DER); the CA keys must be available in their tokens.",
	},
	{
		group: "hsm", name: "list",
		summary: "List configured HSM providers.",
		details: "Prints each hsm_providers entry with its library, model and serial.",
	},
	{
		group: "hsm", name: "token-info",
		summary: "Show information about one HSM token.",
		usage:   "--provider <name> --token <label>",
		options: hsmTokenInfoOptions,
		details: "Opens the provider's PKCS #11 module and the named token without logging in, then prints module and token information.",
	},
	{
		group: "hsm", name: "key-list",
		summary: "List the keys in one HSM token.",
		usage:   "--provider <name> --token <label> [--pin-source <path>|--pin-value <pin>]",
		options: hsmKeyListOptions,
		details: "Prints one entry per private-key or public-key object, with its label, algorithm, type and PKCS #11 URI. Logging in with --pin-source or --pin-value makes private-key objects visible.",
	},
	{
		group: "hsm", name: "key-info",
		summary: "Show the public key of one HSM key pair.",
		usage:   "--key-uri <uri>",
		options: hsmKeyOptions,
		details: "Reads the public key with the URI's object label and prints its type, size and curve.",
	},
	{
		group: "hsm", name: "fetch-uri",
		summary: "Print the PKCS #11 URI of one key label.",
		usage:   "--provider <name> --token <label> --label <key-label> [--pin-source <path>|--pin-value <pin>]",
		options: hsmFetchURIOptions,
		details: "Builds a percent-encoded key URI. When --pin-source or --pin-value is given, the URI carries the same credential and can be used directly as --key-uri.",
	},
	{
		group: "hsm", name: "search-key",
		summary: "Find keys matching a certificate, request or key.",
		usage:   "--in <path> --provider <name> --token <label> [--pin-source <path>|--pin-value <pin>]",
		options: hsmSearchOptions,
		details: "Reads a DER or PEM certificate, PKCS #10 request or public key and prints the token keys whose public key matches. The output format is the same as key-list. Without a PIN only public-key objects are searched.",
	},
	{
		group: "hsm", name: "keygen",
		summary: "Generate an RSA or EC key pair in a token.",
		usage:   "[options]",
		options: hsmKeygenOptions,
		details: "The key pair is created in the token named by --key-uri; the object label must not already exist.",
	},
	{
		group: "hsm", name: "keydel",
		summary: "Delete an HSM key pair.",
		usage:   "--key-uri <uri>",
		options: hsmKeyOptions,
		details: "Destroys the private and public key objects carrying the URI's object label. Deleting an absent key pair succeeds.",
	},
	{
		group: "hsm", name: "pin-set",
		summary: "Change an HSM token's user PIN.",
		usage:   "--key-uri <uri> --new-pin <pin>",
		options: hsmPinSetOptions,
		details: "The old PIN is read from the key URI; the token must be logged in. Prefer pin-source in the URI over pin-value, and note that --new-pin is visible in the process list. Stored CA configurations keep the old PIN: update pin/pin_source for every CA that uses this token; a running anyca-server adopts the new PIN on its next successful reload.",
	},
}

func init() {
	for index := range commands {
		entry := &commands[index]
		switch entry.group + " " + entry.name {
		case "ca create":
			entry.run = cmdCACreate
		case "ca import":
			entry.run = cmdCAImport
		case "ca list":
			entry.run = cmdCAList
		case "ca update":
			entry.run = cmdCAUpdate
		case "ca delete":
			entry.run = cmdCADelete
		case "ca publish-crl":
			entry.run = cmdCAPublishCRL
		case "ca ocsp-renew":
			entry.run = cmdCAOCSPRenew
		case "cert issue":
			entry.run = cmdCertIssue
		case "cert new-root":
			entry.run = cmdCertNewRoot
		case "cert record":
			entry.run = cmdCertRecord
		case "cert revoke":
			entry.run = cmdCertRevoke
		case "cert list":
			entry.run = cmdCertList
		case "crl publish":
			entry.run = cmdCRLPublish
		case "hsm list":
			entry.run = cmdHSMList
		case "hsm token-info":
			entry.run = cmdHSMTokenInfo
		case "hsm key-list":
			entry.run = cmdHSMKeyList
		case "hsm key-info":
			entry.run = cmdHSMKeyInfo
		case "hsm fetch-uri":
			entry.run = cmdHSMFetchURI
		case "hsm search-key":
			entry.run = cmdHSMSearchKey
		case "hsm keygen":
			entry.run = cmdHSMKeygen
		case "hsm keydel":
			entry.run = cmdHSMKeydel
		case "hsm pin-set":
			entry.run = cmdHSMPinSet
		}
	}
}

func findCommand(g, name string) *command {
	for i := range commands {
		if commands[i].group == g && commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

func findGroup(name string) *group {
	for i := range groups {
		if groups[i].name == name {
			return &groups[i]
		}
	}
	return nil
}

func writeIndent(w io.Writer, count int) {
	for i := 0; i < count; i++ {
		fmt.Fprint(w, " ")
	}
}

// writeWrapped prints text with word wrapping at helpWidth.  Continuation
// lines are indented by indent; column is the starting column.
func writeWrapped(w io.Writer, text string, column, indent int) {
	position := 0
	first := true
	for position < len(text) {
		for position < len(text) && text[position] == ' ' {
			position++
		}
		if position >= len(text) {
			break
		}
		start := position
		for position < len(text) && text[position] != ' ' {
			position++
		}
		wordLength := position - start
		if !first && column+1+wordLength > helpWidth {
			fmt.Fprint(w, "\n")
			writeIndent(w, indent)
			column = indent
			first = true
		}
		if !first {
			fmt.Fprint(w, " ")
			column++
		}
		fmt.Fprint(w, text[start:position])
		column += wordLength
		first = false
	}
	fmt.Fprint(w, "\n")
}

func writeOptions(w io.Writer, options []optionHelp) {
	for _, entry := range options {
		if len(entry.option)+4 > helpDescriptionCol {
			fmt.Fprintf(w, "  %s\n", entry.option)
			writeIndent(w, helpDescriptionCol)
		} else {
			fmt.Fprintf(w, "  %-*s", helpDescriptionCol-2, entry.option)
		}
		writeWrapped(w, entry.description, helpDescriptionCol, helpDescriptionCol)
	}
}

func writeDetails(w io.Writer, details string) {
	for _, line := range strings.Split(details, "\n") {
		if line == "" {
			fmt.Fprint(w, "\n")
			continue
		}
		writeIndent(w, 2)
		writeWrapped(w, line, 2, 2)
	}
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "anyca-cli %s\n", versionString())
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, "Usage:\n"+
		"  anyca-cli [global options] <command> <subcommand> [options]\n"+
		"  anyca-cli <command> [<subcommand>] --help\n"+
		"\n"+
		"Commands:\n")
	previousGroup := ""
	for _, entry := range commands {
		if previousGroup != "" && previousGroup != entry.group {
			fmt.Fprint(w, "\n")
		}
		previousGroup = entry.group
		fmt.Fprintf(w, "  %-*s  %-*s  %s\n", helpGroupWidth, entry.group,
			helpCommandWidth, entry.name, entry.summary)
	}
	fmt.Fprint(w, "\nGlobal options:\n")
	writeOptions(w, globalOptions)
	fmt.Fprint(w, "\n"+
		"Run 'anyca-cli <command> --help' for a command's subcommands, or\n"+
		"'anyca-cli <command> <subcommand> --help' for a subcommand's options.\n"+
		"\n"+
		"HSM keys are identified by an RFC 7512 PKCS #11 URI:\n"+
		"  pkcs11:[provider=<name>;][model=<model>;][serial=<serial>;]\n"+
		"         token=<label>;object=<label>?pin-value=<pin>\n"+
		"  provider is an AnyCA extension naming an hsm_providers entry;\n"+
		"  without it, model and serial select exactly one matching entry.\n"+
		"  token and object are CKA_LABEL values; pin-value and pin-source\n"+
		"  (query attributes) are mutually exclusive.\n"+
		"\n"+
		"Publish directories are set by --crl-publish-path and --cacerts-publish-path.\n")
}

func printGroupUsage(w io.Writer, name string) {
	info := findGroup(name)
	if info == nil {
		printUsage(w)
		return
	}
	fmt.Fprintf(w, "Usage: anyca-cli [global options] %s <subcommand> [options]\n\n", name)
	writeIndent(w, 2)
	writeWrapped(w, info.summary, 2, 2)
	fmt.Fprint(w, "\nSubcommands:\n")
	for _, entry := range commands {
		if entry.group != name {
			continue
		}
		fmt.Fprintf(w, "  %-*s  %s\n", helpCommandWidth, entry.name, entry.summary)
	}
	fmt.Fprintf(w, "\nRun 'anyca-cli %s <subcommand> --help' for the options of a subcommand.\n", name)
}

func printCommandUsage(w io.Writer, entry *command) {
	prefix := fmt.Sprintf("Usage: anyca-cli [global options] %s %s", entry.group, entry.name)
	if entry.usage == "" {
		fmt.Fprintf(w, "%s\n", prefix)
	} else {
		fmt.Fprintf(w, "%s ", prefix)
		writeWrapped(w, entry.usage, len(prefix)+1, len("Usage: "))
	}
	fmt.Fprint(w, "\n")
	writeIndent(w, 2)
	writeWrapped(w, entry.summary, 2, 2)
	if len(entry.options) > 0 {
		fmt.Fprint(w, "\nOptions:\n")
		writeOptions(w, entry.options)
	}
	fmt.Fprint(w, "\nGlobal options:\n")
	writeOptions(w, globalOptions)
	if entry.details != "" {
		fmt.Fprint(w, "\nNotes:\n")
		writeDetails(w, entry.details)
	}
}

func (a *app) printCurrentUsage(w io.Writer) {
	if a.command == "" {
		printUsage(w)
		return
	}
	if a.subcommand == "" {
		printGroupUsage(w, a.command)
		return
	}
	entry := findCommand(a.command, a.subcommand)
	if entry == nil {
		printUsage(w)
		return
	}
	printCommandUsage(w, entry)
}
