/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// maxRequestFileSize bounds a CSR read from disk.  PKCS #10 requests used by
// this implementation are a few kilobytes; a large file is a configuration
// or denial-of-service mistake, not a valid request.
const maxRequestFileSize = 1 << 20

// Request is a parsed and verified PKCS #10 certificate signing request.
type Request struct {
	// Raw is the DER encoding of the request.
	Raw []byte
	// SubjectDER preserves the requested subject name.
	SubjectDER []byte
	// PublicKey is the parsed subject public key.
	PublicKey crypto.PublicKey
	// PublicKeyDER is the requested SubjectPublicKeyInfo.
	PublicKeyDER []byte
	// Extensions are the requested extensions.  Only the first
	// extensionRequest attribute (standard OID, or Microsoft's when the
	// standard attribute is absent) is used, matching OpenSSL.
	Extensions []pkix.Extension
}

// LoadRequest reads and verifies a DER or PEM encoded PKCS #10 request.
func LoadRequest(path string) (*Request, error) {
	if path == "" {
		return nil, errors.New("the certificate request path is empty")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the certificate request: %s", path)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRequestFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read the certificate request: %s", path)
	}
	if len(data) > maxRequestFileSize {
		return nil, fmt.Errorf("certificate request %s exceeds %d bytes", path, maxRequestFileSize)
	}
	return ParseRequest(data)
}

// ParseRequest parses and verifies a DER or PEM encoded PKCS #10 request.
func ParseRequest(data []byte) (*Request, error) {
	der := data
	for {
		block, rest := pem.Decode(der)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE REQUEST" || block.Type == "NEW CERTIFICATE REQUEST" {
			der = block.Bytes
			break
		}
		if len(rest) == 0 {
			break
		}
		der = rest
	}
	request, err := parseRequestDER(der)
	if err != nil {
		return nil, fmt.Errorf("cannot parse the certificate request: %w", err)
	}
	return request, nil
}

type certificationRequest struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

type certificationRequestInfo struct {
	Version    int
	Subject    asn1.RawValue
	PublicKey  asn1.RawValue
	Attributes []asn1.RawValue `asn1:"optional,tag:0"`
}

func parseRequestDER(der []byte) (*Request, error) {
	var envelope certificationRequest
	rest, err := asn1.Unmarshal(der, &envelope)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("malformed certificate request")
	}
	if envelope.TBS.Class != 0 || envelope.TBS.Tag != asn1.TagSequence || !envelope.TBS.IsCompound {
		return nil, errors.New("malformed certificate request")
	}
	var info certificationRequestInfo
	rest, err = asn1.Unmarshal(envelope.TBS.FullBytes, &info)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("malformed certificate request")
	}
	if info.Version != 0 {
		return nil, errors.New("unsupported certificate request version")
	}
	if err := checkNameDER(info.Subject.FullBytes); err != nil {
		return nil, errors.New("malformed certificate request subject")
	}
	publicKey, err := x509.ParsePKIXPublicKey(info.PublicKey.FullBytes)
	if err != nil {
		return nil, fmt.Errorf("cannot parse the certificate request public key: %w", err)
	}
	if err := verifyRequestSignature(envelope.TBS.FullBytes, envelope.SignatureAlgorithm,
		envelope.Signature, publicKey); err != nil {
		return nil, errors.New("the certificate request signature is invalid")
	}
	extensions, err := requestExtensions(info.Attributes)
	if err != nil {
		return nil, err
	}
	return &Request{
		Raw:          append([]byte(nil), der...),
		SubjectDER:   append([]byte(nil), info.Subject.FullBytes...),
		PublicKey:    publicKey,
		PublicKeyDER: append([]byte(nil), info.PublicKey.FullBytes...),
		Extensions:   extensions,
	}, nil
}

var (
	oidExtensionRequest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
	oidMSExtensionRequest = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 14}
)

type csrAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

func parseCSRAttribute(raw asn1.RawValue) (csrAttribute, bool) {
	var attr csrAttribute
	rest, err := asn1.Unmarshal(raw.FullBytes, &attr)
	if err != nil || len(rest) != 0 {
		return csrAttribute{}, false
	}
	return attr, true
}

func findCSRAttribute(attributes []asn1.RawValue, oid asn1.ObjectIdentifier) (csrAttribute, bool) {
	for i := range attributes {
		attr, ok := parseCSRAttribute(attributes[i])
		if ok && attr.Type.Equal(oid) {
			return attr, true
		}
	}
	return csrAttribute{}, false
}

func requestExtensions(attributes []asn1.RawValue) ([]pkix.Extension, error) {
	attr, found := findCSRAttribute(attributes, oidExtensionRequest)
	if !found {
		attr, found = findCSRAttribute(attributes, oidMSExtensionRequest)
	}
	if !found {
		return nil, nil
	}

	if attr.Value.Class != 0 || attr.Value.Tag != asn1.TagSet || !attr.Value.IsCompound {
		return nil, errors.New("cannot parse the certificate request extensions")
	}
	// Attribute values is a SET OF ANY; OpenSSL uses the first value.
	var first asn1.RawValue
	remaining := attr.Value.Bytes
	firstSet := true
	for len(remaining) > 0 {
		var value asn1.RawValue
		next, err := asn1.Unmarshal(remaining, &value)
		if err != nil {
			return nil, errors.New("cannot parse the certificate request extensions")
		}
		if firstSet {
			first = value
			firstSet = false
		}
		remaining = next
	}
	if firstSet || first.Class != 0 || first.Tag != asn1.TagSequence || !first.IsCompound {
		return nil, errors.New("cannot parse the certificate request extensions")
	}
	var extensions []pkix.Extension
	rest, err := asn1.Unmarshal(first.FullBytes, &extensions)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("cannot parse the certificate request extensions")
	}
	return extensions, nil
}

func verifyRequestSignature(tbs []byte, algorithm pkix.AlgorithmIdentifier,
	signature asn1.BitString, publicKey crypto.PublicKey) error {
	if signature.BitLength != len(signature.Bytes)*8 || len(signature.Bytes) == 0 {
		return errors.New("invalid signature")
	}
	oid := algorithm.Algorithm
	rsaHash, ecdsaHash := crypto.Hash(0), crypto.Hash(0)
	var pss *pssParameters

	switch {
	case oid.Equal(x509util.OIDRSASHA1):
		rsaHash = crypto.SHA1
	case oid.Equal(x509util.OIDRSASHA256):
		rsaHash = crypto.SHA256
	case oid.Equal(x509util.OIDRSASHA384):
		rsaHash = crypto.SHA384
	case oid.Equal(x509util.OIDRSASHA512):
		rsaHash = crypto.SHA512
	case oid.Equal(x509util.OIDRSASSAPSS):
		options, err := parsePSSParameters(algorithm.Parameters.FullBytes)
		if err != nil {
			return err
		}
		pss = options
		rsaHash = options.hash
	case oid.Equal(x509util.OIDECDSASHA1):
		ecdsaHash = crypto.SHA1
	case oid.Equal(x509util.OIDECDSASHA256):
		ecdsaHash = crypto.SHA256
	case oid.Equal(x509util.OIDECDSASHA384):
		ecdsaHash = crypto.SHA384
	case oid.Equal(x509util.OIDECDSASHA512):
		ecdsaHash = crypto.SHA512
	case oid.Equal(x509util.OIDEd25519):
		key, ok := publicKey.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(key, tbs, signature.Bytes) {
			return errors.New("invalid signature")
		}
		return nil
	case oid.Equal(x509util.OIDMLDSA44), oid.Equal(x509util.OIDMLDSA65), oid.Equal(x509util.OIDMLDSA87):
		key, ok := publicKey.(*mldsa.PublicKey)
		if !ok || mldsa.Verify(key, tbs, signature.Bytes, nil) != nil {
			return errors.New("invalid signature")
		}
		return nil
	default:
		return errors.New("unsupported signature algorithm")
	}

	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if pss != nil {
			return verifyPSSSignature(key, tbs, signature.Bytes, pss)
		}
		if rsaHash == 0 {
			return errors.New("signature algorithm does not match the public key")
		}
		if !rsaHash.Available() {
			return errors.New("signature hash is unavailable")
		}
		hasher := rsaHash.New()
		hasher.Write(tbs)
		if err := rsa.VerifyPKCS1v15(key, rsaHash, hasher.Sum(nil), signature.Bytes); err != nil {
			return err
		}
		return nil
	case *ecdsa.PublicKey:
		if ecdsaHash == 0 {
			return errors.New("signature algorithm does not match the public key")
		}
		if !ecdsaHash.Available() {
			return errors.New("signature hash is unavailable")
		}
		hasher := ecdsaHash.New()
		hasher.Write(tbs)
		if !ecdsa.VerifyASN1(key, hasher.Sum(nil), signature.Bytes) {
			return errors.New("invalid signature")
		}
		return nil
	}
	return errors.New("signature algorithm does not match the public key")
}

// IsCA reports the requested basicConstraints value.  present is false when
// the request has no basicConstraints extension.
func (r *Request) IsCA() (present, isCA bool, err error) {
	var found *pkix.Extension
	for i := range r.Extensions {
		if !r.Extensions[i].Id.Equal(x509util.OIDBasicConstraints) {
			continue
		}
		if found != nil {
			return false, false, errors.New("the certificate request contains duplicate basicConstraints")
		}
		found = &r.Extensions[i]
	}
	if found == nil {
		return false, false, nil
	}
	present, isCA, err = x509util.ParseBasicConstraints(found.Value)
	if err != nil {
		return false, false, errors.New("the certificate request contains malformed basicConstraints")
	}
	return present, isCA, nil
}
