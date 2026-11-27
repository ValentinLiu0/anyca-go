/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package x509util

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// Digest is the message digest used for a certificate or CRL signature.
// SHA-384 is the default and has value zero, mirroring AnyCA's C API.
type Digest int

const (
	SHA384 Digest = iota
	SHA1
	SHA256
	SHA512
)

// DefaultDigest is the certificate and CRL signature digest.
const DefaultDigest = SHA384

// ParseDigest parses sha1, sha256, sha384 or sha512.
func ParseDigest(text string) (Digest, error) {
	switch text {
	case "sha1":
		return SHA1, nil
	case "sha256":
		return SHA256, nil
	case "sha384":
		return SHA384, nil
	case "sha512":
		return SHA512, nil
	}
	return 0, fmt.Errorf("invalid digest: %s", text)
}

// String returns the CLI spelling.
func (d Digest) String() string {
	switch d {
	case SHA1:
		return "sha1"
	case SHA256:
		return "sha256"
	case SHA384:
		return "sha384"
	case SHA512:
		return "sha512"
	}
	return "unknown"
}

// Hash returns the crypto hash.
func (d Digest) Hash() crypto.Hash {
	switch d {
	case SHA1:
		return crypto.SHA1
	case SHA256:
		return crypto.SHA256
	case SHA384:
		return crypto.SHA384
	case SHA512:
		return crypto.SHA512
	}
	return 0
}

// Supported reports whether d names a known digest.
func (d Digest) Supported() bool {
	return d == SHA1 || d == SHA256 || d == SHA384 || d == SHA512
}

// SignatureAlgorithm returns the signature algorithm for a signing key.
// The digest is ignored for ML-DSA, which always signs the message directly.
func (d Digest) SignatureAlgorithm(publicKey crypto.PublicKey) (x509.SignatureAlgorithm, error) {
	scheme, err := d.Scheme(publicKey)
	if err != nil {
		return 0, err
	}
	return scheme.X509, nil
}

// HashFromSignatureOID maps a digest algorithm OID to the crypto hash.
func HashFromSignatureOID(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(OIDSHA1):
		return crypto.SHA1, true
	case oid.Equal(OIDSHA224):
		return crypto.SHA224, true
	case oid.Equal(OIDSHA256):
		return crypto.SHA256, true
	case oid.Equal(OIDSHA384):
		return crypto.SHA384, true
	case oid.Equal(OIDSHA512):
		return crypto.SHA512, true
	case oid.Equal(OIDSHA512_224):
		return crypto.SHA512_224, true
	case oid.Equal(OIDSHA512_256):
		return crypto.SHA512_256, true
	}
	return 0, false
}

// SupportedPublicKey reports whether key can be placed in an X.509
// certificate.
func SupportedPublicKey(key crypto.PublicKey) bool {
	switch key.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey:
		return true
	}
	return false
}

// SignatureScheme is the ASN.1 signature algorithm plus the hash and Go
// signature algorithm that produce it.
type SignatureScheme struct {
	OID        asn1.ObjectIdentifier
	Parameters asn1.RawValue
	Hash       crypto.Hash
	X509       x509.SignatureAlgorithm
}

// Scheme returns the signature algorithm for a signing key.  The digest is
// ignored for ML-DSA, which signs the message directly.
func (d Digest) Scheme(publicKey crypto.PublicKey) (SignatureScheme, error) {
	if !d.Supported() {
		return SignatureScheme{}, errors.New("unsupported signature digest")
	}
	null := asn1.RawValue{FullBytes: []byte{0x05, 0x00}}
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		var oid asn1.ObjectIdentifier
		var algorithm x509.SignatureAlgorithm
		switch d {
		case SHA1:
			oid, algorithm = OIDRSASHA1, x509.SHA1WithRSA
		case SHA256:
			oid, algorithm = OIDRSASHA256, x509.SHA256WithRSA
		case SHA384:
			oid, algorithm = OIDRSASHA384, x509.SHA384WithRSA
		case SHA512:
			oid, algorithm = OIDRSASHA512, x509.SHA512WithRSA
		}
		return SignatureScheme{OID: oid, Parameters: null, Hash: d.Hash(), X509: algorithm}, nil
	case *ecdsa.PublicKey:
		var oid asn1.ObjectIdentifier
		var algorithm x509.SignatureAlgorithm
		switch d {
		case SHA1:
			oid, algorithm = OIDECDSASHA1, x509.ECDSAWithSHA1
		case SHA256:
			oid, algorithm = OIDECDSASHA256, x509.ECDSAWithSHA256
		case SHA384:
			oid, algorithm = OIDECDSASHA384, x509.ECDSAWithSHA384
		case SHA512:
			oid, algorithm = OIDECDSASHA512, x509.ECDSAWithSHA512
		}
		return SignatureScheme{OID: oid, Hash: d.Hash(), X509: algorithm}, nil
	case *mldsa.PublicKey:
		var oid asn1.ObjectIdentifier
		var algorithm x509.SignatureAlgorithm
		switch key.Parameters() {
		case mldsa.MLDSA44():
			oid, algorithm = OIDMLDSA44, x509.MLDSA44
		case mldsa.MLDSA65():
			oid, algorithm = OIDMLDSA65, x509.MLDSA65
		case mldsa.MLDSA87():
			oid, algorithm = OIDMLDSA87, x509.MLDSA87
		default:
			return SignatureScheme{}, errors.New("unsupported ML-DSA parameter set")
		}
		return SignatureScheme{OID: oid, X509: algorithm}, nil
	}
	return SignatureScheme{}, errors.New("unsupported signature key type")
}

// AlgorithmIdentifier returns the PKIX algorithm identifier for the scheme.
func (s SignatureScheme) AlgorithmIdentifier() pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: s.OID, Parameters: s.Parameters}
}

// VerifyData verifies a signature over message.  hash must be zero for
// Ed25519 and ML-DSA and non-zero for RSA and ECDSA.
func VerifyData(publicKey crypto.PublicKey, hash crypto.Hash, message, signature []byte) error {
	switch key := publicKey.(type) {
	case ed25519.PublicKey:
		if hash != 0 {
			return errors.New("unsupported signature hash")
		}
		if len(signature) != ed25519.SignatureSize ||
			!ed25519.Verify(key, message, signature) {
			return errors.New("signature verification failed")
		}
		return nil
	case *mldsa.PublicKey:
		if err := mldsa.Verify(key, message, signature, nil); err != nil {
			return errors.New("signature verification failed")
		}
		return nil
	case *rsa.PublicKey, *ecdsa.PublicKey:
		if hash == 0 || !hash.Available() {
			return errors.New("unsupported signature hash")
		}
		hasher := hash.New()
		hasher.Write(message)
		digest := hasher.Sum(nil)
		switch key := key.(type) {
		case *rsa.PublicKey:
			if err := rsa.VerifyPKCS1v15(key, hash, digest, signature); err != nil {
				return errors.New("signature verification failed")
			}
			return nil
		case *ecdsa.PublicKey:
			if !ecdsa.VerifyASN1(key, digest, signature) {
				return errors.New("signature verification failed")
			}
			return nil
		}
	}
	return errors.New("unsupported signature key type")
}
