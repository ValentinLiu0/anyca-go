/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package crl builds X.509 v2 certificate revocation lists.
package crl

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// Entry is one revoked certificate.
type Entry struct {
	Serial    []byte
	RevokedAt int64
	Reason    int
}

// Builder assembles an X.509 v2 CRL.
type Builder struct {
	issuerCertificate *x509.Certificate

	thisUpdate int64
	nextUpdate int64

	entries    []Entry
	extensions []pkix.Extension
}

// NewBuilder returns an empty v2 CRL builder.
func NewBuilder() *Builder {
	return &Builder{}
}

// SetIssuerCertificate sets the issuer from a DER-encoded CA certificate.
func (b *Builder) SetIssuerCertificate(der []byte) error {
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("cannot parse the CRL issuer certificate: %w", err)
	}
	if !x509util.IsCACertificate(certificate) {
		return errors.New("the CRL issuer certificate is not a CA")
	}
	b.issuerCertificate = certificate
	return nil
}

// IssuerCertificate returns the configured issuer certificate.
func (b *Builder) IssuerCertificate() *x509.Certificate { return b.issuerCertificate }

// SetUpdateTimes sets thisUpdate and nextUpdate as Unix seconds.  thisUpdate
// zero selects the current time.  nextUpdate is required and must follow
// thisUpdate.
func (b *Builder) SetUpdateTimes(thisUpdate, nextUpdate int64) error {
	if nextUpdate == 0 {
		return errors.New("a CRL must include nextUpdate")
	}
	if err := checkTime(nextUpdate); err != nil {
		return errors.New("invalid CRL nextUpdate time")
	}
	if thisUpdate != 0 {
		if err := checkTime(thisUpdate); err != nil {
			return errors.New("invalid CRL thisUpdate time")
		}
		if nextUpdate <= thisUpdate {
			return errors.New("CRL nextUpdate must follow thisUpdate")
		}
	} else if now := time.Now().Unix(); nextUpdate <= now {
		return errors.New("CRL nextUpdate must be in the future")
	}
	b.thisUpdate = thisUpdate
	b.nextUpdate = nextUpdate
	return nil
}

func checkTime(seconds int64) error {
	_, err := asn1.Marshal(time.Unix(seconds, 0).UTC())
	return err
}

// AddRevokedCertificate adds one revoked certificate.  reason is an RFC 5280
// reasonCode in 0..10 excluding 7 (unused) and 8 (removeFromCRL, which is
// only valid in a delta CRL); zero omits the reasonCode entry extension.
func (b *Builder) AddRevokedCertificate(serial []byte, revokedAt int64, reason int) error {
	if err := x509util.ValidateSerial(serial); err != nil {
		return err
	}
	if reason < 0 || reason > 10 || reason == 7 || reason == 8 {
		return fmt.Errorf("invalid CRL reason code: %d", reason)
	}
	if err := checkTime(revokedAt); err != nil {
		return errors.New("invalid certificate revocation time")
	}
	b.entries = append(b.entries, Entry{
		Serial:    append([]byte(nil), serial...),
		RevokedAt: revokedAt,
		Reason:    reason,
	})
	return nil
}

// AddCRLNumber adds the non-critical cRLNumber extension.
func (b *Builder) AddCRLNumber(number uint64) error {
	value, err := asn1.Marshal(new(big.Int).SetUint64(number))
	if err != nil {
		return fmt.Errorf("cannot encode the CRL number: %w", err)
	}
	b.extensions = append(b.extensions, pkix.Extension{Id: x509util.OIDCRLNumber, Value: value})
	return nil
}

// AddAuthorityKeyIdentifier adds the non-critical authorityKeyIdentifier
// extension from the issuer certificate.
func (b *Builder) AddAuthorityKeyIdentifier() error {
	if b.issuerCertificate == nil {
		return errors.New("the issuer certificate must be set before the authority key identifier")
	}
	extension, err := x509util.AuthorityKeyIdentifier(b.issuerCertificate)
	if err != nil {
		return err
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

// AddExtension appends an already encoded CRL extension.
func (b *Builder) AddExtension(oid asn1.ObjectIdentifier, critical bool, value []byte) error {
	if len(oid) == 0 {
		return errors.New("invalid CRL extension OID")
	}
	extension, err := x509util.NewExtension(oid, critical, value)
	if err != nil {
		return fmt.Errorf("invalid CRL extension OID: %w", err)
	}
	b.extensions = append(b.extensions, extension)
	return nil
}

type tbsCertList struct {
	Raw                 asn1.RawContent
	Version             int
	Signature           pkix.AlgorithmIdentifier
	Issuer              asn1.RawValue
	ThisUpdate          time.Time
	NextUpdate          time.Time                 `asn1:"optional"`
	RevokedCertificates []pkix.RevokedCertificate `asn1:"optional"`
	Extensions          []pkix.Extension          `asn1:"optional,tag:0,explicit"`
}

type certificateList struct {
	TBSCertList        tbsCertList
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// Create signs and encodes the CRL.  The digest is ignored for ML-DSA
// signers.  The result is re-parsed and its signature verified against the
// issuer certificate.
func (b *Builder) Create(signer crypto.Signer, digest x509util.Digest) ([]byte, error) {
	if signer == nil || signer.Public() == nil {
		return nil, errors.New("missing CRL signing key")
	}
	if b.issuerCertificate == nil {
		return nil, errors.New("the CRL issuer is not set")
	}
	if b.nextUpdate == 0 {
		return nil, errors.New("a CRL must include nextUpdate")
	}
	scheme, err := digest.Scheme(signer.Public())
	if err != nil {
		return nil, err
	}

	thisUpdate := b.thisUpdate
	if thisUpdate == 0 {
		thisUpdate = time.Now().Unix()
	}
	if b.nextUpdate <= thisUpdate {
		return nil, errors.New("CRL nextUpdate must follow thisUpdate")
	}

	revoked := make([]pkix.RevokedCertificate, 0, len(b.entries))
	for _, entry := range b.entries {
		extensions := make([]pkix.Extension, 0, 1)
		if entry.Reason != 0 {
			value, err := asn1.Marshal(asn1.Enumerated(entry.Reason))
			if err != nil {
				return nil, fmt.Errorf("cannot encode the CRL reason code: %w", err)
			}
			extensions = append(extensions, pkix.Extension{Id: x509util.OIDReasonCode, Value: value})
		}
		revoked = append(revoked, pkix.RevokedCertificate{
			SerialNumber:   new(big.Int).SetBytes(entry.Serial),
			RevocationTime: time.Unix(entry.RevokedAt, 0).UTC(),
			Extensions:     extensions,
		})
	}

	tbs := tbsCertList{
		Version:    1, // v2
		Signature:  scheme.AlgorithmIdentifier(),
		Issuer:     asn1.RawValue{FullBytes: b.issuerCertificate.RawSubject},
		ThisUpdate: time.Unix(thisUpdate, 0).UTC(),
		NextUpdate: time.Unix(b.nextUpdate, 0).UTC(),
		Extensions: b.extensions,
	}
	if len(revoked) > 0 {
		tbs.RevokedCertificates = revoked
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, fmt.Errorf("cannot encode the TBSCertList: %w", err)
	}
	tbs.Raw = tbsDER

	var options crypto.SignerOpts = crypto.Hash(0)
	if scheme.Hash != 0 {
		options = scheme.Hash
	}
	signature, err := crypto.SignMessage(signer, rand.Reader, tbsDER, options)
	if err != nil {
		return nil, fmt.Errorf("cannot sign the CRL: %w", err)
	}

	der, err := asn1.Marshal(certificateList{
		TBSCertList:        tbs,
		SignatureAlgorithm: scheme.AlgorithmIdentifier(),
		SignatureValue:     asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
	})
	if err != nil {
		return nil, fmt.Errorf("cannot encode the CRL: %w", err)
	}
	parsed, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("cannot parse the generated CRL: %w", err)
	}
	if !bytes.Equal(parsed.RawIssuer, b.issuerCertificate.RawSubject) {
		return nil, errors.New("the generated CRL has an unexpected issuer")
	}
	if err := x509util.VerifyData(b.issuerCertificate.PublicKey, scheme.Hash,
		parsed.RawTBSRevocationList, parsed.Signature); err != nil {
		return nil, fmt.Errorf("the generated CRL failed signature verification: %w", err)
	}
	return der, nil
}
