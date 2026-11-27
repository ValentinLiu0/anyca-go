/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cert

import (
	"crypto"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// pssParameters is the part of RSASSA-PSS-params that affects verification.
// RFC 4055 defaults apply: SHA-1 for both the message digest and the MGF1
// hash, a salt length of 20, and trailer field 1.
type pssParameters struct {
	hash       crypto.Hash
	mgfHash    crypto.Hash
	saltLength int
}

func parsePSSParameters(der []byte) (*pssParameters, error) {
	type encodedParameters struct {
		Hash         pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
		Mask         pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
		SaltLength   int                      `asn1:"explicit,optional,tag:2,default:20"`
		TrailerField int                      `asn1:"explicit,optional,tag:3,default:1"`
	}
	// Absent parameters mean the RFC 4055 defaults.  encoding/asn1 only
	// applies struct tag defaults to fields it actually decodes, and an empty
	// parameter list may be encoded as no bytes at all, so seed them here.
	encoded := encodedParameters{SaltLength: 20, TrailerField: 1}
	if len(der) > 0 {
		rest, err := asn1.Unmarshal(der, &encoded)
		if err != nil || len(rest) != 0 {
			return nil, errors.New("malformed RSASSA-PSS parameters")
		}
	}
	hash := crypto.SHA1
	if len(encoded.Hash.Algorithm) > 0 {
		decoded, ok := x509util.HashFromSignatureOID(encoded.Hash.Algorithm)
		if !ok {
			return nil, errors.New("unsupported RSASSA-PSS digest")
		}
		hash = decoded
	}
	// The mask generation function defaults to MGF1 with SHA-1 (RFC 4055),
	// which need not match the message digest hash.  Reusing the digest hash
	// here rejects requests that OpenSSL produces with its default MGF1 hash.
	mgfHash := crypto.SHA1
	if len(encoded.Mask.Algorithm) > 0 {
		if !encoded.Mask.Algorithm.Equal(x509util.OIDMGF1) {
			return nil, errors.New("unsupported RSASSA-PSS mask generation function")
		}
		var mgf1Hash pkix.AlgorithmIdentifier
		rest, err := asn1.Unmarshal(encoded.Mask.Parameters.FullBytes, &mgf1Hash)
		if err != nil || len(rest) != 0 {
			return nil, errors.New("malformed RSASSA-PSS mask generation parameters")
		}
		decoded, ok := x509util.HashFromSignatureOID(mgf1Hash.Algorithm)
		if !ok {
			return nil, errors.New("unsupported RSASSA-PSS mask generation hash")
		}
		mgfHash = decoded
	}
	if encoded.TrailerField != 1 {
		return nil, errors.New("unsupported RSASSA-PSS trailer field")
	}
	if encoded.SaltLength < 0 {
		return nil, errors.New("invalid RSASSA-PSS salt length")
	}
	if !hash.Available() || !mgfHash.Available() {
		return nil, errors.New("signature hash is unavailable")
	}
	return &pssParameters{hash: hash, mgfHash: mgfHash, saltLength: encoded.SaltLength}, nil
}

// pssSaltLengthFits reports whether a salt of saltLength bytes fits in an
// encoded message of emBits bits together with a digest of hLen bytes.
// RFC 8017 section 8.1.2 requires emLen >= hLen + sLen + 2; writing the check
// this way cannot overflow for an attacker-supplied salt length.
func pssSaltLengthFits(emBits, hLen, saltLength int) bool {
	emLen := (emBits + 7) / 8
	return saltLength >= 0 && emLen >= hLen+2 && saltLength <= emLen-hLen-2
}

// verifyPSSSignature verifies an RSASSA-PSS signature.  Go's rsa.VerifyPSS
// only supports an MGF1 hash equal to the message digest hash; RFC 8017 also
// allows them to differ, so those requests use the verification below.
func verifyPSSSignature(key *rsa.PublicKey, message, signature []byte, parameters *pssParameters) error {
	if key == nil || key.N == nil || parameters == nil ||
		!parameters.hash.Available() || !parameters.mgfHash.Available() {
		return errors.New("invalid signature")
	}
	// Reject an impossible salt length here as well as in verifyEMSA_PSS.
	// rsa.VerifyPSS performs the length arithmetic internally, and with an
	// attacker-supplied salt length near MaxInt it overflows and panics.
	if key.N.BitLen() < 2 ||
		!pssSaltLengthFits(key.N.BitLen()-1, parameters.hash.Size(), parameters.saltLength) {
		return errors.New("invalid signature")
	}
	hasher := parameters.hash.New()
	hasher.Write(message)
	digest := hasher.Sum(nil)
	// An explicit salt length of zero is legal (RFC 4055), but
	// rsa.PSSOptions uses zero to mean PSSSaltLengthAuto.  Use the explicit
	// implementation there so a request that declares an empty salt is not
	// verified with an auto-detected, non-empty one.
	if parameters.mgfHash == parameters.hash && parameters.saltLength != 0 {
		return rsa.VerifyPSS(key, parameters.hash, digest, signature,
			&rsa.PSSOptions{SaltLength: parameters.saltLength, Hash: parameters.hash})
	}
	return verifyPSSWithMGFHash(key, digest, signature, parameters)
}

// verifyPSSWithMGFHash implements RSASSA-PSS-VERIFY (RFC 8017 section 8.1.2)
// with an MGF1 hash that differs from the message digest hash.
func verifyPSSWithMGFHash(key *rsa.PublicKey, digest, signature []byte,
	parameters *pssParameters) error {
	modBits := key.N.BitLen()
	if modBits < 2 || key.E < 2 {
		return errors.New("invalid signature")
	}
	if len(signature) != key.Size() {
		return errors.New("invalid signature")
	}
	s := new(big.Int).SetBytes(signature)
	if s.Cmp(key.N) >= 0 {
		return errors.New("invalid signature")
	}
	m := new(big.Int).Exp(s, big.NewInt(int64(key.E)), key.N)
	emBits := modBits - 1
	emLen := (emBits + 7) / 8
	if m.BitLen() > emBits {
		return errors.New("invalid signature")
	}
	em := make([]byte, emLen)
	m.FillBytes(em)
	return verifyEMSA_PSS(digest, em, emBits, parameters)
}

func verifyEMSA_PSS(digest, em []byte, emBits int, parameters *pssParameters) error {
	hLen := parameters.hash.Size()
	sLen := parameters.saltLength
	emLen := (emBits + 7) / 8
	if len(em) != emLen || len(digest) != hLen {
		return errors.New("invalid signature")
	}
	// RFC 8017 section 8.1.2 step 3, written so that an oversized sLen cannot
	// overflow the comparison and reach the negative-slice panic below.
	if sLen < 0 || emLen < hLen+2 || sLen > emLen-hLen-2 {
		return errors.New("invalid signature")
	}
	if em[emLen-1] != 0xbc {
		return errors.New("invalid signature")
	}
	db := em[:emLen-hLen-1]
	h := em[emLen-hLen-1 : emLen-1]
	bitMask := byte(0xff >> (8*emLen - emBits))
	if em[0]&^bitMask != 0 {
		return errors.New("invalid signature")
	}
	mgf1XOR(db, parameters.mgfHash, h)
	db[0] &= bitMask
	psLen := emLen - hLen - sLen - 2
	for _, value := range db[:psLen] {
		if value != 0 {
			return errors.New("invalid signature")
		}
	}
	if db[psLen] != 0x01 {
		return errors.New("invalid signature")
	}
	salt := db[len(db)-sLen:]
	hasher := parameters.hash.New()
	var prefix [8]byte
	hasher.Write(prefix[:])
	hasher.Write(digest)
	hasher.Write(salt)
	hPrime := hasher.Sum(nil)
	if subtle.ConstantTimeCompare(hPrime, h) != 1 {
		return errors.New("invalid signature")
	}
	return nil
}

// mgf1XOR applies MGF1 (RFC 8017 appendix B.2.1) to seed and XORs the result
// into out.
func mgf1XOR(out []byte, hash crypto.Hash, seed []byte) {
	var counter [4]byte
	hasher := hash.New()
	done := 0
	for index := uint32(0); done < len(out); index++ {
		binary.BigEndian.PutUint32(counter[:], index)
		hasher.Reset()
		hasher.Write(seed)
		hasher.Write(counter[:])
		digest := hasher.Sum(nil)
		for _, value := range digest {
			if done >= len(out) {
				break
			}
			out[done] ^= value
			done++
		}
	}
}
