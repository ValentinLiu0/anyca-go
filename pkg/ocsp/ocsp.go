/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package ocsp implements RFC 6960 OCSP request parsing and response
// generation, including request and response nonces and the preferred
// signature algorithms extension.  The standard library's OCSP support is
// intentionally not used because it cannot emit response extensions.
package ocsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// Errors reported by this package.
var (
	ErrArgument       = errors.New("ocsp: invalid argument")
	ErrRequestDecode  = errors.New("ocsp: cannot decode request")
	ErrResponseEncode = errors.New("ocsp: cannot encode response")
	ErrSign           = errors.New("ocsp: signature failed")
)

// Status is the certificate status carried by a SingleResponse.
type Status int

const (
	StatusGood Status = iota
	StatusRevoked
	StatusUnknown
)

// StatusInfo describes the status of one query.
type StatusInfo struct {
	Status    Status
	RevokedAt int64
	Reason    int
}

// Response status values from RFC 6960 section 4.2.1.
type ResponseStatus int

const (
	ResponseSuccessful    ResponseStatus = 0
	ResponseMalformed     ResponseStatus = 1
	ResponseInternalError ResponseStatus = 2
	ResponseTryLater      ResponseStatus = 3
	ResponseSigRequired   ResponseStatus = 5
	ResponseUnauthorized  ResponseStatus = 6
)

// SignatureAlgorithm selects the response signature algorithm.
type SignatureAlgorithm int

const (
	SignatureDefault SignatureAlgorithm = iota
	SignatureRSASHA1
	SignatureRSASHA256
	SignatureRSASHA384
	SignatureRSASHA512
	SignatureECDSASHA1
	SignatureECDSASHA256
	SignatureECDSASHA384
	SignatureECDSASHA512
	SignatureMLDSA44
	SignatureMLDSA65
	SignatureMLDSA87
)

// SignerType is the kind of key in an OCSP signing certificate.
type SignerType int

const (
	SignerRSA SignerType = iota
	SignerECDSA
	SignerMLDSA44
	SignerMLDSA65
	SignerMLDSA87
)

type signatureInfo struct {
	algorithm SignatureAlgorithm
	signer    SignerType
	oid       asn1.ObjectIdentifier
	hash      crypto.Hash
}

var signatureInfos = []signatureInfo{
	{SignatureRSASHA1, SignerRSA, x509util.OIDRSASHA1, crypto.SHA1},
	{SignatureRSASHA256, SignerRSA, x509util.OIDRSASHA256, crypto.SHA256},
	{SignatureRSASHA384, SignerRSA, x509util.OIDRSASHA384, crypto.SHA384},
	{SignatureRSASHA512, SignerRSA, x509util.OIDRSASHA512, crypto.SHA512},
	{SignatureECDSASHA1, SignerECDSA, x509util.OIDECDSASHA1, crypto.SHA1},
	{SignatureECDSASHA256, SignerECDSA, x509util.OIDECDSASHA256, crypto.SHA256},
	{SignatureECDSASHA384, SignerECDSA, x509util.OIDECDSASHA384, crypto.SHA384},
	{SignatureECDSASHA512, SignerECDSA, x509util.OIDECDSASHA512, crypto.SHA512},
	{SignatureMLDSA44, SignerMLDSA44, x509util.OIDMLDSA44, 0},
	{SignatureMLDSA65, SignerMLDSA65, x509util.OIDMLDSA65, 0},
	{SignatureMLDSA87, SignerMLDSA87, x509util.OIDMLDSA87, 0},
}

func signatureInfoFor(algorithm SignatureAlgorithm) (signatureInfo, bool) {
	for _, info := range signatureInfos {
		if info.algorithm == algorithm {
			return info, true
		}
	}
	return signatureInfo{}, false
}

func signerTypeFor(publicKey crypto.PublicKey) (SignerType, error) {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		return SignerRSA, nil
	case *ecdsa.PublicKey:
		return SignerECDSA, nil
	case *mldsa.PublicKey:
		switch key.Parameters() {
		case mldsa.MLDSA44():
			return SignerMLDSA44, nil
		case mldsa.MLDSA65():
			return SignerMLDSA65, nil
		case mldsa.MLDSA87():
			return SignerMLDSA87, nil
		}
	}
	return 0, errors.New("unsupported OCSP signing key type")
}

// SignerTypeForCertificate returns the signing key kind of certificate.
func SignerTypeForCertificate(certificate *x509.Certificate) (SignerType, error) {
	if certificate == nil || certificate.PublicKey == nil {
		return 0, errors.New("unsupported OCSP signer certificate")
	}
	return signerTypeFor(certificate.PublicKey)
}

// DefaultSignatureAlgorithm returns the default response signature algorithm
// for a signer type: SHA-256 for RSA and ECDSA, the matching ML-DSA set
// otherwise.
func DefaultSignatureAlgorithm(signerType SignerType) SignatureAlgorithm {
	switch signerType {
	case SignerRSA:
		return SignatureRSASHA256
	case SignerECDSA:
		return SignatureECDSASHA256
	case SignerMLDSA44:
		return SignatureMLDSA44
	case SignerMLDSA65:
		return SignatureMLDSA65
	case SignerMLDSA87:
		return SignatureMLDSA87
	}
	return SignatureDefault
}

// SupportedAlgorithms returns the response signature algorithms supported by
// a signer key type, in preference order.
func SupportedAlgorithms(signerType SignerType) []SignatureAlgorithm {
	var algorithms []SignatureAlgorithm
	for _, info := range signatureInfos {
		if info.signer == signerType {
			algorithms = append(algorithms, info.algorithm)
		}
	}
	return algorithms
}

// Hash returns the digest the algorithm signs.
func (a SignatureAlgorithm) Hash() crypto.Hash {
	if info, ok := signatureInfoFor(a); ok {
		return info.hash
	}
	return 0
}

// String returns the CLI spelling.
func (a SignatureAlgorithm) String() string {
	switch a {
	case SignatureDefault:
		return "default"
	case SignatureRSASHA1:
		return "rsa-sha1"
	case SignatureRSASHA256:
		return "rsa-sha256"
	case SignatureRSASHA384:
		return "rsa-sha384"
	case SignatureRSASHA512:
		return "rsa-sha512"
	case SignatureECDSASHA1:
		return "ecdsa-sha1"
	case SignatureECDSASHA256:
		return "ecdsa-sha256"
	case SignatureECDSASHA384:
		return "ecdsa-sha384"
	case SignatureECDSASHA512:
		return "ecdsa-sha512"
	case SignatureMLDSA44:
		return "ml-dsa-44"
	case SignatureMLDSA65:
		return "ml-dsa-65"
	case SignatureMLDSA87:
		return "ml-dsa-87"
	}
	return "unknown"
}

var (
	oidNonce         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidPrefSignature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 8}
	oidBasicResponse = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
)

// CertID identifies one certificate in an OCSP request.
type CertID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	Hash           crypto.Hash
	IssuerNameHash []byte
	// IssuerKeyHash is empty when the request omitted it, as some
	// certutil configurations do.
	IssuerKeyHash []byte
	SerialNumber  *big.Int
}

// Serial returns the serial as canonical big-endian bytes.  Zero is one
// 0x00 byte.
func (c CertID) Serial() []byte {
	if c.SerialNumber == nil || c.SerialNumber.Sign() == 0 {
		return []byte{0}
	}
	return c.SerialNumber.Bytes()
}

// maxNonceLength is the RFC 9654 Nonce SIZE upper bound.  Requests with a
// nonce longer than this are malformed; 33..128-byte nonces are valid even
// though the responder may choose not to echo them.
const maxNonceLength = 128

// MaxQueries bounds the number of SingleRequests in one OCSP request.  The
// responder performs database work for every query, so without a bound a
// 10 KiB request could turn one HTTP transaction into hundreds of lookups.
const MaxQueries = 32

// Request is a parsed OCSP request.
type Request struct {
	certIDs    []CertID
	extensions []pkix.Extension
	singles    [][]pkix.Extension
	nonce      []byte
	// nonceExtension preserves the extnValue of the extension that carried
	// the nonce, whether it was a request extension or a single-request one,
	// so the response can echo the same DER.
	nonceExtension []byte
	hasNonce       bool

	prefPresent bool
	prefValid   bool
	prefEntries []preferredSignature
}

// preferredSignature is one PreferredSignatureAlgorithm entry.  The optional
// public key identifier names the public-key algorithm of the certificate
// the client prefers for signing the response.
type preferredSignature struct {
	algorithm   SignatureAlgorithm
	publicKeyID asn1.ObjectIdentifier
	hasKeyID    bool
}

// Parsed ASN.1 structures.
type certIDASN1 struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type singleRequestASN1 struct {
	CertID     certIDASN1
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:0"`
}

type tbsRequestASN1 struct {
	Version       asn1.RawValue `asn1:"optional,explicit,tag:0"`
	RequestorName asn1.RawValue `asn1:"optional,explicit,tag:1"`
	RequestList   []singleRequestASN1
	Extensions    []pkix.Extension `asn1:"optional,explicit,tag:2"`
}

type requestSignatureASN1 struct {
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       []asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type ocspRequestASN1 struct {
	TBS               tbsRequestASN1
	OptionalSignature *requestSignatureASN1 `asn1:"optional,explicit,tag:0"`
}

type preferredSignatureASN1 struct {
	SignatureIdentifier pkix.AlgorithmIdentifier
	PublicKeyIdentifier asn1.RawValue `asn1:"optional"`
}

// ParseRequest parses and validates a DER-encoded OCSP request.
func ParseRequest(der []byte) (*Request, error) {
	if len(der) == 0 {
		return nil, ErrArgument
	}
	var envelope ocspRequestASN1
	rest, err := asn1.Unmarshal(der, &envelope)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: malformed request", ErrRequestDecode)
	}
	if len(envelope.TBS.RequestList) == 0 {
		return nil, fmt.Errorf("%w: request contains no queries", ErrRequestDecode)
	}
	if len(envelope.TBS.RequestList) > MaxQueries {
		return nil, fmt.Errorf("%w: request contains %d queries (maximum %d)",
			ErrRequestDecode, len(envelope.TBS.RequestList), MaxQueries)
	}
	version := envelope.TBS.Version
	if len(version.FullBytes) > 0 {
		// encoding/asn1 does not strip an explicit tag from an
		// asn1.RawValue field, so version holds the [0] wrapper.  Parse the
		// Version INTEGER inside it.
		if version.Class != asn1.ClassContextSpecific || version.Tag != 0 ||
			!version.IsCompound {
			return nil, fmt.Errorf("%w: malformed request version", ErrRequestDecode)
		}
		var value int
		rest, err := asn1.Unmarshal(version.Bytes, &value)
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("%w: malformed request version", ErrRequestDecode)
		}
		if value != 0 {
			return nil, fmt.Errorf("%w: unsupported request version", ErrRequestDecode)
		}
	}
	if len(envelope.TBS.RequestorName.FullBytes) > 0 {
		// As with version, the RawValue holds the [1] wrapper; validate the
		// GeneralName inside it.
		wrapper := envelope.TBS.RequestorName
		if wrapper.Class != asn1.ClassContextSpecific || wrapper.Tag != 1 ||
			!wrapper.IsCompound {
			return nil, fmt.Errorf("%w: malformed requestor name", ErrRequestDecode)
		}
		var name asn1.RawValue
		rest, err := asn1.Unmarshal(wrapper.Bytes, &name)
		if err != nil || len(rest) != 0 ||
			name.Class != asn1.ClassContextSpecific || name.Tag > 8 {
			return nil, fmt.Errorf("%w: malformed requestor name", ErrRequestDecode)
		}
	}

	request := &Request{}
	for i := range envelope.TBS.RequestList {
		single := &envelope.TBS.RequestList[i]
		id, err := convertCertID(single.CertID)
		if err != nil {
			return nil, fmt.Errorf("%w: query %d: %v", ErrRequestDecode, i, err)
		}
		request.certIDs = append(request.certIDs, id)
		request.singles = append(request.singles, single.Extensions)
		for _, extension := range single.Extensions {
			if extension.Critical && !extension.Id.Equal(oidNonce) {
				return nil, fmt.Errorf("%w: unrecognized critical single request extension", ErrRequestDecode)
			}
		}
	}
	request.extensions = envelope.TBS.Extensions
	if err := request.parseExtensions(); err != nil {
		return nil, err
	}
	return request, nil
}

func convertCertID(id certIDASN1) (CertID, error) {
	if len(id.IssuerNameHash) == 0 || len(id.IssuerNameHash) > 64 {
		return CertID{}, errors.New("invalid issuer name hash")
	}
	if len(id.IssuerKeyHash) > 64 {
		return CertID{}, errors.New("invalid issuer key hash")
	}
	if id.SerialNumber != nil && id.SerialNumber.Sign() < 0 {
		return CertID{}, errors.New("negative serial number")
	}
	if id.SerialNumber == nil {
		return CertID{}, errors.New("missing serial number")
	}
	hash, ok := x509util.HashFromSignatureOID(id.HashAlgorithm.Algorithm)
	if !ok {
		// The responder cannot evaluate an unknown CertID hash algorithm;
		// report the request as malformed instead of guessing UNKNOWN.
		return CertID{}, errors.New("unsupported certID hash algorithm")
	}
	result := CertID{
		HashAlgorithm:  id.HashAlgorithm,
		Hash:           hash,
		IssuerNameHash: append([]byte(nil), id.IssuerNameHash...),
		IssuerKeyHash:  append([]byte(nil), id.IssuerKeyHash...),
		SerialNumber:   new(big.Int).Set(id.SerialNumber),
	}
	return result, nil
}

func decodeNonceExtension(extension pkix.Extension) ([]byte, error) {
	var nonce []byte
	rest, err := asn1.Unmarshal(extension.Value, &nonce)
	if err != nil || len(rest) != 0 || len(nonce) < 1 || len(nonce) > maxNonceLength {
		return nil, fmt.Errorf("%w: invalid nonce", ErrRequestDecode)
	}
	return nonce, nil
}

func (r *Request) parseExtensions() error {
	for _, extension := range r.extensions {
		if extension.Id.Equal(oidNonce) {
			nonce, err := decodeNonceExtension(extension)
			if err != nil {
				return err
			}
			if !r.hasNonce {
				r.nonce = append([]byte(nil), nonce...)
				r.nonceExtension = append([]byte(nil), extension.Value...)
				r.hasNonce = true
			}
			continue
		}
		if !extension.Critical {
			continue
		}
		if extension.Id.Equal(oidPrefSignature) {
			algorithms, err := parsePreferredSignatures(extension.Value)
			if err != nil {
				return fmt.Errorf("%w: invalid preferred signature algorithms", ErrRequestDecode)
			}
			if !r.prefPresent {
				r.prefPresent = true
				r.prefValid = true
				r.prefEntries = algorithms
			}
			continue
		}
		return fmt.Errorf("%w: unrecognized critical request extension", ErrRequestDecode)
	}
	// Some clients put the nonce in a SingleRequest extension instead of the
	// TBSRequest extensions.  Accept the first one there when no request-level
	// nonce was supplied; RFC 9654 still expects the response to echo it.
	if !r.hasNonce {
		for _, extensions := range r.singles {
			found := false
			for _, extension := range extensions {
				if !extension.Id.Equal(oidNonce) {
					continue
				}
				nonce, err := decodeNonceExtension(extension)
				if err != nil {
					return err
				}
				r.nonce = append([]byte(nil), nonce...)
				r.nonceExtension = append([]byte(nil), extension.Value...)
				r.hasNonce = true
				found = true
				break
			}
			if found {
				break
			}
		}
	}
	if !r.prefPresent {
		// A malformed non-critical preferred-algorithms extension is
		// ignored for validation but cannot be used for selection.
		for _, extension := range r.extensions {
			if !extension.Id.Equal(oidPrefSignature) {
				continue
			}
			r.prefPresent = true
			if algorithms, err := parsePreferredSignatures(extension.Value); err == nil {
				r.prefValid = true
				r.prefEntries = algorithms
			}
			break
		}
	}
	return nil
}

func parsePreferredSignatures(value []byte) ([]preferredSignature, error) {
	var encoded []preferredSignatureASN1
	rest, err := asn1.Unmarshal(value, &encoded)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("malformed preferred signature algorithms")
	}
	entries := make([]preferredSignature, 0, len(encoded))
	for _, item := range encoded {
		entry := preferredSignature{}
		if len(item.PublicKeyIdentifier.FullBytes) > 0 {
			if item.PublicKeyIdentifier.Class != 0 ||
				item.PublicKeyIdentifier.Tag != asn1.TagSequence ||
				!item.PublicKeyIdentifier.IsCompound {
				return nil, errors.New("malformed public key algorithm identifier")
			}
			var identifier pkix.AlgorithmIdentifier
			rest, err := asn1.Unmarshal(item.PublicKeyIdentifier.FullBytes, &identifier)
			if err != nil || len(rest) != 0 || len(identifier.Algorithm) == 0 {
				return nil, errors.New("malformed public key algorithm identifier")
			}
			entry.publicKeyID = append(asn1.ObjectIdentifier(nil), identifier.Algorithm...)
			entry.hasKeyID = true
		}
		algorithm, ok := algorithmFromOID(item.SignatureIdentifier.Algorithm)
		if !ok {
			// Unknown signature algorithms are ignored, as required for a
			// preference list; a known public key identifier is still kept
			// with the entry if the signature algorithm is known.
			continue
		}
		entry.algorithm = algorithm
		entries = append(entries, entry)
	}
	return entries, nil
}

func algorithmFromOID(oid asn1.ObjectIdentifier) (SignatureAlgorithm, bool) {
	for _, info := range signatureInfos {
		if oid.Equal(info.oid) {
			return info.algorithm, true
		}
	}
	return SignatureDefault, false
}

// QueryCount returns the number of single requests.
func (r *Request) QueryCount() int {
	if r == nil {
		return 0
	}
	return len(r.certIDs)
}

// CertID returns the CertID of query index.
func (r *Request) CertID(index int) (CertID, error) {
	if r == nil || index < 0 || index >= len(r.certIDs) {
		return CertID{}, ErrArgument
	}
	return r.certIDs[index], nil
}

// Serial returns the serial of query index as canonical big-endian bytes.
func (r *Request) Serial(index int) ([]byte, error) {
	if r == nil || index < 0 || index >= len(r.certIDs) {
		return nil, ErrArgument
	}
	return r.certIDs[index].Serial(), nil
}

// Nonce returns the request nonce, if any.
func (r *Request) Nonce() ([]byte, bool) {
	if r == nil || !r.hasNonce {
		return nil, false
	}
	return append([]byte(nil), r.nonce...), true
}

// PreferredSignature returns the first client-preferred algorithm that is
// supported, or SignatureDefault when the request has no usable preference.
// It ignores the optional public-key identifier; use PreferredSignatureFor
// when the signer's key type is known.
func (r *Request) PreferredSignature(supported []SignatureAlgorithm) SignatureAlgorithm {
	return r.preferredSignature(false, SignerRSA, supported)
}

// PreferredSignatureFor returns the first client-preferred algorithm that is
// supported by signerType and whose optional public-key identifier, when
// present, matches signerType.  Entries naming another public-key algorithm
// are skipped rather than selected and then rejected during signing.
func (r *Request) PreferredSignatureFor(signerType SignerType, supported []SignatureAlgorithm) SignatureAlgorithm {
	return r.preferredSignature(true, signerType, supported)
}

func (r *Request) preferredSignature(checkKey bool, signerType SignerType,
	supported []SignatureAlgorithm) SignatureAlgorithm {
	if r == nil || !r.prefPresent || !r.prefValid || len(supported) == 0 {
		return SignatureDefault
	}
	keyOID, hasKeyOID := publicKeyOIDFor(signerType)
	for _, preferred := range r.prefEntries {
		if checkKey && preferred.hasKeyID &&
			(!hasKeyOID || !preferred.publicKeyID.Equal(keyOID)) {
			continue
		}
		for _, candidate := range supported {
			if preferred.algorithm == candidate {
				return preferred.algorithm
			}
		}
	}
	return SignatureDefault
}

func publicKeyOIDFor(signerType SignerType) (asn1.ObjectIdentifier, bool) {
	switch signerType {
	case SignerRSA:
		return oidRSAEncryption, true
	case SignerECDSA:
		return oidECPublicKey, true
	case SignerMLDSA44:
		return x509util.OIDMLDSA44, true
	case SignerMLDSA65:
		return x509util.OIDMLDSA65, true
	case SignerMLDSA87:
		return x509util.OIDMLDSA87, true
	}
	return nil, false
}

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

// Params configures response generation.
type Params struct {
	// SignerCertificate supplies the responder name (its subject) and the
	// certificate embedded in the response.
	SignerCertificate *x509.Certificate
	// Signer signs the ResponseData.
	Signer crypto.Signer
	// Statuses must contain one entry per query, in request order.
	Statuses []StatusInfo
	// NextUpdateMinutes adds a nextUpdate of now plus this many minutes;
	// zero omits nextUpdate.
	NextUpdateMinutes uint32
	// SignatureAlgorithm selects the response signature algorithm.
	// SignatureDefault uses the signer type's default.
	SignatureAlgorithm SignatureAlgorithm
}

type responseDataASN1 struct {
	ResponderID        asn1.RawValue
	ProducedAt         asn1.RawValue
	Responses          []singleResponseASN1
	ResponseExtensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type singleResponseASN1 struct {
	CertID           asn1.RawValue
	CertStatus       asn1.RawValue
	ThisUpdate       asn1.RawValue
	NextUpdate       asn1.RawValue    `asn1:"optional,explicit,tag:0"`
	SingleExtensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type basicResponseASN1 struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       []asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type responseBytesASN1 struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type ocspResponseASN1 struct {
	Status        asn1.Enumerated
	ResponseBytes responseBytesASN1 `asn1:"optional,explicit,tag:0"`
}

func generalizedTime(seconds int64) (asn1.RawValue, error) {
	t := time.Unix(seconds, 0).UTC()
	year := t.Year()
	if year < 0 || year > 9999 {
		return asn1.RawValue{}, errors.New("time out of range")
	}
	text := fmt.Sprintf("%04d%02d%02d%02d%02d%02dZ",
		year, int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second())
	return asn1.RawValue{Class: 0, Tag: asn1.TagGeneralizedTime, Bytes: []byte(text)}, nil
}

// GenerateResponse builds a successful OCSP response for request.
func GenerateResponse(request *Request, params Params) ([]byte, error) {
	if request == nil || params.SignerCertificate == nil || params.Signer == nil ||
		len(params.Statuses) != len(request.certIDs) {
		return nil, ErrArgument
	}
	signerType, err := signerTypeFor(params.SignerCertificate.PublicKey)
	if err != nil {
		return nil, err
	}
	algorithm := params.SignatureAlgorithm
	if algorithm == SignatureDefault {
		algorithm = DefaultSignatureAlgorithm(signerType)
	}
	info, ok := signatureInfoFor(algorithm)
	if !ok || info.signer != signerType {
		return nil, errors.New("unsupported OCSP signature algorithm")
	}

	now := time.Now().Unix()
	thisUpdate, err := generalizedTime(now)
	if err != nil {
		return nil, err
	}
	var nextUpdate asn1.RawValue
	hasNextUpdate := false
	if params.NextUpdateMinutes != 0 {
		increment := int64(params.NextUpdateMinutes) * 60
		if now > (1<<63-1)-increment {
			return nil, errors.New("invalid OCSP nextUpdate")
		}
		inner, err := generalizedTime(now + increment)
		if err != nil {
			return nil, err
		}
		// The field is [0] EXPLICIT GeneralizedTime.  encoding/asn1 does
		// not apply the explicit tag to asn1.RawValue, so build the
		// wrapper here.
		innerDER, err := asn1.Marshal(inner)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot encode nextUpdate", ErrResponseEncode)
		}
		nextUpdate = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: innerDER}
		hasNextUpdate = true
	}

	responses := make([]singleResponseASN1, 0, len(request.certIDs))
	for i := range request.certIDs {
		id := request.certIDs[i]
		status := params.Statuses[i]
		certIDDER, err := asn1.Marshal(certIDASN1{
			HashAlgorithm:  id.HashAlgorithm,
			IssuerNameHash: id.IssuerNameHash,
			IssuerKeyHash:  id.IssuerKeyHash,
			SerialNumber:   id.SerialNumber,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: cannot encode CertID", ErrResponseEncode)
		}
		certStatus, err := encodeCertStatus(status)
		if err != nil {
			return nil, err
		}
		single := singleResponseASN1{
			CertID:     asn1.RawValue{FullBytes: certIDDER},
			CertStatus: certStatus,
			ThisUpdate: thisUpdate,
		}
		if hasNextUpdate {
			single.NextUpdate = nextUpdate
		}
		responses = append(responses, single)
	}

	responseData := responseDataASN1{
		ResponderID: asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: params.SignerCertificate.RawSubject},
		ProducedAt:  thisUpdate,
		Responses:   responses,
	}
	if request.hasNonce {
		responseData.ResponseExtensions = []pkix.Extension{{
			Id:    oidNonce,
			Value: append([]byte(nil), requestNonceExtension(request)...),
		}}
	}
	responseDataDER, err := asn1.Marshal(responseData)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode ResponseData", ErrResponseEncode)
	}

	var options crypto.SignerOpts = crypto.Hash(0)
	if info.hash != 0 {
		if !info.hash.Available() {
			return nil, errors.New("OCSP signature hash is unavailable")
		}
		options = info.hash
	}
	signature, err := crypto.SignMessage(params.Signer, rand.Reader, responseDataDER, options)
	if err != nil || len(signature) == 0 {
		return nil, fmt.Errorf("%w: %v", ErrSign, err)
	}
	if err := x509util.VerifyData(params.SignerCertificate.PublicKey, info.hash,
		responseDataDER, signature); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSign, err)
	}

	algorithmIdentifier := pkix.AlgorithmIdentifier{Algorithm: info.oid}
	if info.signer == SignerRSA {
		algorithmIdentifier.Parameters = asn1.RawValue{FullBytes: []byte{0x05, 0x00}}
	}
	basicDER, err := asn1.Marshal(basicResponseASN1{
		TBS:                asn1.RawValue{FullBytes: responseDataDER},
		SignatureAlgorithm: algorithmIdentifier,
		Signature:          asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
		Certificates:       []asn1.RawValue{{FullBytes: params.SignerCertificate.Raw}},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode BasicOCSPResponse: %v", ErrResponseEncode, err)
	}
	responseDER, err := asn1.Marshal(ocspResponseASN1{
		Status: asn1.Enumerated(ResponseSuccessful),
		ResponseBytes: responseBytesASN1{
			ResponseType: oidBasicResponse,
			Response:     basicDER,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode OCSPResponse: %v", ErrResponseEncode, err)
	}
	return responseDER, nil
}

// requestNonceExtension returns the extnValue bytes of the nonce extension
// used by the request, preserving its DER encoding so the response can echo
// it whether it came from the request or a single-request extension.
func requestNonceExtension(request *Request) []byte {
	if request == nil || !request.hasNonce {
		return nil
	}
	return request.nonceExtension
}

func encodeCertStatus(status StatusInfo) (asn1.RawValue, error) {
	switch status.Status {
	case StatusGood:
		return asn1.RawValue{FullBytes: []byte{0x80, 0x00}}, nil
	case StatusUnknown:
		return asn1.RawValue{FullBytes: []byte{0x82, 0x00}}, nil
	case StatusRevoked:
		// A stored reason may be 7/8 or out of range in a legacy database.
		// The certificate is still revoked, so keep the status and omit the
		// reasonCode entry rather than failing the whole response.
		reason := status.Reason
		if reason < 0 || reason > 10 || reason == 7 || reason == 8 {
			reason = 0
		}
		revokedAt, err := generalizedTime(status.RevokedAt)
		if err != nil {
			return asn1.RawValue{}, errors.New("invalid OCSP revocation time")
		}
		body, err := asn1.Marshal(revokedAt)
		if err != nil {
			return asn1.RawValue{}, err
		}
		if reason != 0 {
			enumerated, err := asn1.Marshal(asn1.Enumerated(reason))
			if err != nil {
				return asn1.RawValue{}, err
			}
			reasonValue, err := asn1.Marshal(asn1.RawValue{FullBytes: enumerated})
			if err != nil {
				return asn1.RawValue{}, err
			}
			explicit, err := asn1.Marshal(asn1.RawValue{
				Class: 2, Tag: 0, IsCompound: true, Bytes: reasonValue,
			})
			if err != nil {
				return asn1.RawValue{}, err
			}
			body = append(body, explicit...)
		}
		return asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: body}, nil
	default:
		return asn1.RawValue{}, errors.New("invalid OCSP certificate status")
	}
}

// GenerateErrorResponse returns an OCSPResponse carrying only an error
// responseStatus.  The successful status is rejected.
func GenerateErrorResponse(status ResponseStatus) ([]byte, error) {
	switch status {
	case ResponseMalformed, ResponseInternalError, ResponseTryLater,
		ResponseSigRequired, ResponseUnauthorized:
	default:
		return nil, ErrArgument
	}
	return []byte{0x30, 0x03, 0x0a, 0x01, byte(status)}, nil
}

// SignatureAlgorithmsFromOIDs is a helper for configuration-facing code that
// has parsed OIDs.
func SignatureAlgorithmsFromOIDs(oids []asn1.ObjectIdentifier) []SignatureAlgorithm {
	algorithms := make([]SignatureAlgorithm, 0, len(oids))
	for _, oid := range oids {
		if algorithm, ok := algorithmFromOID(oid); ok {
			algorithms = append(algorithms, algorithm)
		}
	}
	return algorithms
}
