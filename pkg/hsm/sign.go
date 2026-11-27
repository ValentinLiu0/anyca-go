/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package hsm

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"

	pkcs11 "github.com/otpki/pkcs11/raw"
)

// Digest algorithm object identifiers used in PKCS #1 v1.5 DigestInfo.
// RFC 8017 Section 9.2 requires the hash algorithm's own OID here, not the
// signature algorithm's (sha256WithRSAEncryption and friends); verifiers such
// as crypto/rsa compare the DigestInfo prefix byte for byte.
var (
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

func hashOID(hash crypto.Hash) (asn1.ObjectIdentifier, bool) {
	switch hash {
	case crypto.SHA1:
		return oidSHA1, true
	case crypto.SHA256:
		return oidSHA256, true
	case crypto.SHA384:
		return oidSHA384, true
	case crypto.SHA512:
		return oidSHA512, true
	}
	return nil, false
}

// DigestInfo is the PKCS #1 v1.5 DigestInfo structure.
type DigestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

// Signer signs with a token private key.  It implements crypto.Signer.
type Signer struct {
	token      *Token
	label      string
	info       *KeyInfo
	alwaysAuth bool
	ctx        context.Context
}

// Signer returns a signer for the private key with the given label.
func (t *Token) Signer(label string) (*Signer, error) {
	return t.SignerContext(context.Background(), label)
}

// SignerContext is Signer with cancellation while waiting for the token
// operation gate.  The returned signer implements crypto.Signer; each Sign
// call reuses ctx only while waiting for the gate, not during C_Sign itself.
func (t *Token) SignerContext(ctx context.Context, label string) (*Signer, error) {
	info, err := t.PublicKeyContext(ctx, label)
	if err != nil {
		return nil, err
	}
	signer := &Signer{token: t, label: label, info: info, ctx: ctx}
	alwaysAuth, err := t.alwaysAuthenticateContext(ctx, label)
	if err != nil {
		return nil, err
	}
	signer.alwaysAuth = alwaysAuth
	return signer, nil
}

func (t *Token) alwaysAuthenticateContext(ctx context.Context, label string) (bool, error) {
	value := false
	err := t.withSessionContext(ctx, false, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		object, found, err := t.findObject(ctx, session, pkcs11.CKO_PRIVATE_KEY, label)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: no private key with label %q", ErrObjectNotFound, label)
		}
		value, err = t.getBool(ctx, session, object, pkcs11.CKA_ALWAYS_AUTHENTICATE)
		return err
	})
	return value, err
}

// Info returns the public key material.
func (s *Signer) Info() *KeyInfo { return s.info }

// Label returns the key label.
func (s *Signer) Label() string { return s.label }

// Public implements crypto.Signer.
func (s *Signer) Public() crypto.PublicKey { return s.info.Public }

// Sign implements crypto.Signer.  For RSA and ECDSA, digest is a precomputed
// hash; for ML-DSA, digest carries the message because the scheme has no
// prehash.
func (s *Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return s.sign(ctx, rand, digest, opts)
}

// sign signs with ctx while waiting for the token operation gate.
func (s *Signer) sign(ctx context.Context, rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.info.Type == KeyMLDSA {
		return s.signRaw(ctx, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ML_DSA, nil)}, digest, s.alwaysAuth)
	}
	hash := crypto.Hash(0)
	if opts != nil {
		hash = opts.HashFunc()
	}
	oid, ok := hashOID(hash)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported signature hash", ErrMechanism)
	}
	switch s.info.Type {
	case KeyRSA:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			return s.signPSS(ctx, digest, hash, pss.SaltLength)
		}
		info, err := asn1.Marshal(DigestInfo{
			Algorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oid,
				Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
			},
			Digest: digest,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSign, err)
		}
		return s.signRaw(ctx, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)}, info, s.alwaysAuth)
	case KeyEC:
		signature, err := s.signRaw(ctx, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, digest, s.alwaysAuth)
		if err != nil {
			return nil, err
		}
		return ecdsaRawToASN1(signature, s.info.Curve)
	}
	return nil, fmt.Errorf("%w: unsupported key type", ErrMechanism)
}

func (s *Signer) signPSS(ctx context.Context, digest []byte, hash crypto.Hash, saltLength int) ([]byte, error) {
	hashAlg, mgf, hashLen, ok := pssMechanism(hash)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported RSA-PSS hash", ErrMechanism)
	}
	var salt uint
	switch saltLength {
	case rsa.PSSSaltLengthAuto:
		return nil, fmt.Errorf("%w: RSA-PSS salt length auto is not supported", ErrMechanism)
	case rsa.PSSSaltLengthEqualsHash:
		salt = hashLen
	default:
		salt = uint(saltLength)
	}
	parameters := pkcs11.PSSParams{HashAlg: hashAlg, MGF: mgf, SaltLen: salt}
	return s.signRaw(ctx, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_PSS, parameters)}, digest, s.alwaysAuth)
}

func pssMechanism(hash crypto.Hash) (hashAlg, mgf, hashLen uint, ok bool) {
	switch hash {
	case crypto.SHA1:
		return pkcs11.CKM_SHA_1, pkcs11.CKG_MGF1_SHA1, 20, true
	case crypto.SHA256:
		return pkcs11.CKM_SHA256, pkcs11.CKG_MGF1_SHA256, 32, true
	case crypto.SHA384:
		return pkcs11.CKM_SHA384, pkcs11.CKG_MGF1_SHA384, 48, true
	case crypto.SHA512:
		return pkcs11.CKM_SHA512, pkcs11.CKG_MGF1_SHA512, 64, true
	}
	return 0, 0, 0, false
}

// SignMessage signs a message with hash.  ML-DSA signs the message directly.
func (s *Signer) SignMessage(message []byte, hash crypto.Hash) ([]byte, error) {
	if s.info.Type == KeyMLDSA {
		return s.Sign(nil, message, crypto.Hash(0))
	}
	if _, ok := hashOID(hash); !ok {
		return nil, fmt.Errorf("%w: unsupported signature hash", ErrMechanism)
	}
	if !hash.Available() {
		return nil, fmt.Errorf("%w: signature hash is unavailable", ErrMechanism)
	}
	hasher := hash.New()
	hasher.Write(message)
	return s.Sign(nil, hasher.Sum(nil), hash)
}

// SignatureHash returns the hash the signer consumes for RSA/ECDSA, or zero
// for ML-DSA.
func (s *Signer) SignatureHash() crypto.Hash {
	if s.info.Type == KeyMLDSA {
		return 0
	}
	return crypto.SHA384
}

func (s *Signer) signRaw(ctx context.Context, mechanism []*pkcs11.Mechanism, data []byte, contextLogin bool) ([]byte, error) {
	var signature []byte
	err := s.token.withSessionContext(ctx, true, func(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) error {
		object, found, err := s.token.findObject(ctx, session, pkcs11.CKO_PRIVATE_KEY, s.label)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: no private key with label %q", ErrObjectNotFound, s.label)
		}
		if err := ctx.SignInit(session, mechanism, object); err != nil {
			return pkcs11Error("C_SignInit", err)
		}
		if contextLogin {
			pin := s.token.pinCopy()
			defer clear(pin)
			if len(pin) == 0 {
				return fmt.Errorf("%w: the key requires authentication but the URI has no PIN", ErrNotLoggedIn)
			}
			if err := ctx.Login(session, pkcs11.CKU_CONTEXT_SPECIFIC, pin); err != nil {
				return pkcs11Error("C_Login(CKU_CONTEXT_SPECIFIC)", err)
			}
		}
		signature, err = ctx.Sign(session, data)
		if err != nil {
			return pkcs11Error("C_Sign", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}

func ecdsaRawToASN1(signature []byte, curve Curve) ([]byte, error) {
	if len(signature) == 0 || len(signature)%2 != 0 {
		return nil, fmt.Errorf("%w: invalid raw ECDSA signature", ErrSign)
	}
	size := len(signature) / 2
	// The curve's byte size may be smaller than a padded token signature.
	expected := (curve.EllipticCurve().Params().BitSize + 7) / 8
	if size != expected && len(signature) != 0 {
		if size < expected {
			return nil, fmt.Errorf("%w: ECDSA signature is too short", ErrSign)
		}
	}
	half := len(signature) / 2
	r := new(big.Int).SetBytes(signature[:half])
	s := new(big.Int).SetBytes(signature[half:])
	encoded, err := asn1.Marshal(struct {
		R *big.Int
		S *big.Int
	}{r, s})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSign, err)
	}
	return encoded, nil
}

// VerifyMessage verifies a signature over message using the public key and
// hash.  ECDSA signatures are ASN.1 DER.
func (s *Signer) VerifyMessage(message []byte, hash crypto.Hash, signature []byte) error {
	switch public := s.info.Public.(type) {
	case *rsa.PublicKey:
		if hash == 0 || !hash.Available() {
			return fmt.Errorf("%w: unsupported signature hash", ErrVerify)
		}
		hasher := hash.New()
		hasher.Write(message)
		if err := rsa.VerifyPKCS1v15(public, hash, hasher.Sum(nil), signature); err != nil {
			return fmt.Errorf("%w: %v", ErrVerify, err)
		}
		return nil
	case *ecdsa.PublicKey:
		if hash == 0 || !hash.Available() {
			return fmt.Errorf("%w: unsupported signature hash", ErrVerify)
		}
		hasher := hash.New()
		hasher.Write(message)
		if !ecdsa.VerifyASN1(public, hasher.Sum(nil), signature) {
			return fmt.Errorf("%w: ECDSA verification failure", ErrVerify)
		}
		return nil
	case *mldsa.PublicKey:
		if err := mldsa.Verify(public, message, signature, nil); err != nil {
			return fmt.Errorf("%w: %v", ErrVerify, err)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported public key", ErrVerify)
	}
}

// EqualPublicKey compares two supported public keys.
func EqualPublicKey(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	switch key := a.(type) {
	case *rsa.PublicKey:
		other, ok := b.(*rsa.PublicKey)
		return ok && key.Equal(other)
	case *ecdsa.PublicKey:
		other, ok := b.(*ecdsa.PublicKey)
		return ok && key.Equal(other)
	case *mldsa.PublicKey:
		other, ok := b.(*mldsa.PublicKey)
		return ok && key.Equal(other)
	}
	return false
}

// IsVerify reports whether err means a bad signature.
func IsVerify(err error) bool {
	return errors.Is(err, ErrVerify)
}
