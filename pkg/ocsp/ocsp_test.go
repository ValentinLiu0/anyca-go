/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package ocsp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func makeCertificates(t *testing.T) (caKey *ecdsa.PrivateKey, caDER []byte, caCert *x509.Certificate,
	signerKey *ecdsa.PrivateKey, signerDER []byte, signerCert *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caBuilder := cert.NewBuilder()
	if err := caBuilder.SetSubject("CN=OCSP Test CA,O=AnyCA"); err != nil {
		t.Fatal(err)
	}
	if err := caBuilder.SetPublicKey(caKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := caBuilder.AddSubjectKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := caBuilder.AddBasicConstraints(true, nil); err != nil {
		t.Fatal(err)
	}
	if err := caBuilder.AddKeyUsage(x509util.KUKeyCertSign | x509util.KUCRLSign | x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	caDER, err = caBuilder.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	signerKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerBuilder := cert.NewBuilder()
	if err := signerBuilder.SetIssuerCertificate(caDER); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.SetSubject("CN=OCSP Signer"); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.SetPublicKey(signerKey.Public()); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.AddSubjectKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.AddAuthorityKeyIdentifier(); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.AddBasicConstraints(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.AddKeyUsage(x509util.KUDigitalSignature); err != nil {
		t.Fatal(err)
	}
	if err := signerBuilder.AddExtendedKeyUsage([]asn1.ObjectIdentifier{x509util.OIDOCSPSigning}); err != nil {
		t.Fatal(err)
	}
	signerDER, err = signerBuilder.Create(caKey, x509util.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	signerCert, err = x509.ParseCertificate(signerDER)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func buildRequest(t *testing.T, caCert *x509.Certificate, nonce []byte) []byte {
	t.Helper()
	nameHash := sha1.Sum(caCert.RawSubject)
	id := certIDASN1{
		HashAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  x509util.OIDSHA1,
			Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
		},
		IssuerNameHash: nameHash[:],
		IssuerKeyHash:  caCert.SubjectKeyId,
		SerialNumber:   new(big.Int).SetBytes([]byte{0x01, 0x02, 0x03, 0x04}),
	}
	nonceValue, err := asn1.Marshal(nonce)
	if err != nil {
		t.Fatal(err)
	}
	extensions := []pkix.Extension{
		{Id: oidNonce, Critical: true, Value: nonceValue},
	}
	publicKeyIdentifier, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: oidECPublicKey})
	if err != nil {
		t.Fatal(err)
	}
	preferred := []preferredSignatureASN1{{
		SignatureIdentifier: pkix.AlgorithmIdentifier{Algorithm: x509util.OIDECDSASHA384},
		PublicKeyIdentifier: asn1.RawValue{FullBytes: publicKeyIdentifier},
	}}
	preferredValue, err := asn1.Marshal(preferred)
	if err != nil {
		t.Fatal(err)
	}
	extensions = append(extensions, pkix.Extension{Id: oidPrefSignature, Critical: true, Value: preferredValue})
	request := ocspRequestASN1{TBS: tbsRequestASN1{
		RequestList: []singleRequestASN1{{CertID: id}},
		Extensions:  extensions,
	}}
	der, err := asn1.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func buildRequestSingleNonce(t *testing.T, caCert *x509.Certificate, nonce []byte) []byte {
	t.Helper()
	nameHash := sha1.Sum(caCert.RawSubject)
	id := certIDASN1{
		HashAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  x509util.OIDSHA1,
			Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
		},
		IssuerNameHash: nameHash[:],
		IssuerKeyHash:  caCert.SubjectKeyId,
		SerialNumber:   new(big.Int).SetBytes([]byte{0x01, 0x02, 0x03, 0x04}),
	}
	nonceValue, err := asn1.Marshal(nonce)
	if err != nil {
		t.Fatal(err)
	}
	request := ocspRequestASN1{TBS: tbsRequestASN1{
		RequestList: []singleRequestASN1{{
			CertID: id,
			Extensions: []pkix.Extension{
				{Id: oidNonce, Critical: true, Value: nonceValue},
			},
		}},
	}}
	der, err := asn1.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestNonceLengthBounds(t *testing.T) {
	_, _, caCert, _, _, _ := makeCertificates(t)
	for _, length := range []int{1, 32, 33, 128} {
		nonce := bytes.Repeat([]byte{0x5a}, length)
		request, err := ParseRequest(buildRequest(t, caCert, nonce))
		if err != nil {
			t.Errorf("nonce length %d rejected: %v", length, err)
			continue
		}
		got, ok := request.Nonce()
		if !ok || !bytes.Equal(got, nonce) {
			t.Errorf("nonce length %d = %x, %v", length, got, ok)
		}
	}
	for _, length := range []int{0, 129} {
		nonce := bytes.Repeat([]byte{0x5a}, length)
		if _, err := ParseRequest(buildRequest(t, caCert, nonce)); err == nil {
			t.Errorf("nonce length %d accepted", length)
		}
	}
}

func TestSingleRequestExtensionNonce(t *testing.T) {
	_, _, caCert, signerKey, _, signerCert := makeCertificates(t)
	nonce := bytes.Repeat([]byte{0x42}, 33)
	request, err := ParseRequest(buildRequestSingleNonce(t, caCert, nonce))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := request.Nonce()
	if !ok || !bytes.Equal(got, nonce) {
		t.Fatalf("nonce = %x, %v", got, ok)
	}
	responseDER, err := GenerateResponse(request, Params{
		SignerCertificate:  signerCert,
		Signer:             signerKey,
		Statuses:           []StatusInfo{{Status: StatusGood}},
		SignatureAlgorithm: SignatureECDSASHA384,
	})
	if err != nil {
		t.Fatal(err)
	}
	var response ocspResponseASN1
	rest, err := asn1.Unmarshal(responseDER, &response)
	if err != nil || len(rest) != 0 {
		t.Fatalf("response decode: %v", err)
	}
	var basic basicResponseASN1
	rest, err = asn1.Unmarshal(response.ResponseBytes.Response, &basic)
	if err != nil || len(rest) != 0 {
		t.Fatalf("basic decode: %v", err)
	}
	var data responseDataASN1
	rest, err = asn1.Unmarshal(basic.TBS.FullBytes, &data)
	if err != nil || len(rest) != 0 {
		t.Fatalf("response data decode: %v", err)
	}
	if len(data.ResponseExtensions) != 1 || !data.ResponseExtensions[0].Id.Equal(oidNonce) {
		t.Fatalf("response extensions: %+v", data.ResponseExtensions)
	}
	var responseNonce []byte
	if _, err := asn1.Unmarshal(data.ResponseExtensions[0].Value, &responseNonce); err != nil ||
		!bytes.Equal(responseNonce, nonce) {
		t.Errorf("response nonce = %x, %v", responseNonce, err)
	}
}

// A request with many SingleRequests would otherwise multiply the database
// work done for one HTTP request, so the parser bounds the query count.
func TestParseRequestQueryLimit(t *testing.T) {
	build := func(count int) []byte {
		id := certIDASN1{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  x509util.OIDSHA1,
				Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
			},
			IssuerNameHash: bytes.Repeat([]byte{0x01}, 20),
			IssuerKeyHash:  bytes.Repeat([]byte{0x02}, 20),
			SerialNumber:   big.NewInt(1),
		}
		singles := make([]singleRequestASN1, count)
		for index := range singles {
			singles[index] = singleRequestASN1{CertID: id}
		}
		der, err := asn1.Marshal(ocspRequestASN1{TBS: tbsRequestASN1{RequestList: singles}})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	request, err := ParseRequest(build(MaxQueries))
	if err != nil {
		t.Fatalf("ParseRequest(%d queries): %v", MaxQueries, err)
	}
	if request.QueryCount() != MaxQueries {
		t.Errorf("queries = %d, want %d", request.QueryCount(), MaxQueries)
	}
	if _, err := ParseRequest(build(MaxQueries + 1)); !errors.Is(err, ErrRequestDecode) {
		t.Errorf("ParseRequest(%d queries) error = %v, want ErrRequestDecode", MaxQueries+1, err)
	}
}

func TestParseAndGenerate(t *testing.T) {
	_, _, caCert, signerKey, _, signerCert := makeCertificates(t)
	nonce := []byte("0123456789abcdef")
	requestDER := buildRequest(t, caCert, nonce)
	request, err := ParseRequest(requestDER)
	if err != nil {
		t.Fatal(err)
	}
	if request.QueryCount() != 1 {
		t.Fatalf("queries = %d", request.QueryCount())
	}
	id, err := request.CertID(0)
	if err != nil {
		t.Fatal(err)
	}
	if id.Hash != crypto.SHA1 || len(id.IssuerKeyHash) != 20 {
		t.Errorf("cert id: hash %v key hash %d", id.Hash, len(id.IssuerKeyHash))
	}
	gotNonce, ok := request.Nonce()
	if !ok || string(gotNonce) != string(nonce) {
		t.Errorf("nonce = %x, %v", gotNonce, ok)
	}
	if algorithm := request.PreferredSignature(SupportedAlgorithms(SignerECDSA)); algorithm != SignatureECDSASHA384 {
		t.Errorf("preferred = %v", algorithm)
	}
	if algorithm := request.PreferredSignatureFor(SignerECDSA, SupportedAlgorithms(SignerECDSA)); algorithm != SignatureECDSASHA384 {
		t.Errorf("preferred for ECDSA = %v", algorithm)
	}
	if algorithm := request.PreferredSignatureFor(SignerRSA, SupportedAlgorithms(SignerRSA)); algorithm != SignatureDefault {
		t.Errorf("preferred for RSA with an EC identifier = %v, want default", algorithm)
	}

	responseDER, err := GenerateResponse(request, Params{
		SignerCertificate:  signerCert,
		Signer:             signerKey,
		Statuses:           []StatusInfo{{Status: StatusGood}},
		NextUpdateMinutes:  10,
		SignatureAlgorithm: SignatureECDSASHA384,
	})
	if err != nil {
		t.Fatal(err)
	}

	var response ocspResponseASN1
	rest, err := asn1.Unmarshal(responseDER, &response)
	if err != nil || len(rest) != 0 {
		t.Fatalf("response decode: %v", err)
	}
	if int(response.Status) != 0 || len(response.ResponseBytes.Response) == 0 {
		t.Fatalf("status = %d, bytes %v", response.Status, response.ResponseBytes)
	}
	if !response.ResponseBytes.ResponseType.Equal(oidBasicResponse) {
		t.Errorf("response type = %v", response.ResponseBytes.ResponseType)
	}
	var basic basicResponseASN1
	rest, err = asn1.Unmarshal(response.ResponseBytes.Response, &basic)
	if err != nil || len(rest) != 0 {
		t.Fatalf("basic decode: %v", err)
	}
	if len(basic.Certificates) != 1 || len(basic.Certificates[0].FullBytes) == 0 {
		t.Fatalf("certificates = %d", len(basic.Certificates))
	}
	if err := x509util.VerifyData(signerCert.PublicKey, crypto.SHA384,
		basic.TBS.FullBytes, basic.Signature.Bytes); err != nil {
		t.Fatalf("response signature: %v", err)
	}
	var data responseDataASN1
	rest, err = asn1.Unmarshal(basic.TBS.FullBytes, &data)
	if err != nil || len(rest) != 0 {
		t.Fatalf("response data decode: %v", err)
	}
	if len(data.Responses) != 1 || len(data.Responses[0].CertStatus.FullBytes) != 2 ||
		data.Responses[0].CertStatus.FullBytes[0] != 0x80 {
		t.Errorf("single response status: %x", data.Responses[0].CertStatus.FullBytes)
	}
	if len(data.ResponseExtensions) != 1 || data.ResponseExtensions[0].Critical ||
		!data.ResponseExtensions[0].Id.Equal(oidNonce) {
		t.Errorf("response extensions: %+v", data.ResponseExtensions)
	}
	var responseNonce []byte
	if _, err := asn1.Unmarshal(data.ResponseExtensions[0].Value, &responseNonce); err != nil ||
		string(responseNonce) != string(nonce) {
		t.Errorf("response nonce: %x %v", responseNonce, err)
	}
}

func TestRevokedStatus(t *testing.T) {
	_, _, caCert, signerKey, _, signerCert := makeCertificates(t)
	request, err := ParseRequest(buildRequest(t, caCert, []byte{1}))
	if err != nil {
		t.Fatal(err)
	}
	revokedAt := time.Now().Unix() - 300
	responseDER, err := GenerateResponse(request, Params{
		SignerCertificate: signerCert,
		Signer:            signerKey,
		Statuses:          []StatusInfo{{Status: StatusRevoked, RevokedAt: revokedAt, Reason: 4}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var response ocspResponseASN1
	if _, err := asn1.Unmarshal(responseDER, &response); err != nil || len(response.ResponseBytes.Response) == 0 {
		t.Fatalf("decode: %v", err)
	}
	var basic basicResponseASN1
	if _, err := asn1.Unmarshal(response.ResponseBytes.Response, &basic); err != nil {
		t.Fatal(err)
	}
	var data responseDataASN1
	if _, err := asn1.Unmarshal(basic.TBS.FullBytes, &data); err != nil {
		t.Fatal(err)
	}
	status := data.Responses[0].CertStatus
	if len(status.FullBytes) == 0 || status.FullBytes[0] != 0xa1 {
		t.Fatalf("revoked status = %x", status.FullBytes)
	}
}

// A stored reasonCode outside the CRLReason enumeration (7 and 8 are unused,
// and a corrupted store can hold any integer) must not fail the response:
// the certificate is still revoked, so only the optional reason is omitted.
func TestRevokedStatusLegacyReason(t *testing.T) {
	_, _, caCert, signerKey, _, signerCert := makeCertificates(t)
	for _, reason := range []int{-1, 7, 8, 99} {
		request, err := ParseRequest(buildRequest(t, caCert, []byte{1}))
		if err != nil {
			t.Fatal(err)
		}
		responseDER, err := GenerateResponse(request, Params{
			SignerCertificate: signerCert,
			Signer:            signerKey,
			Statuses: []StatusInfo{{
				Status: StatusRevoked, RevokedAt: time.Now().Unix() - 60, Reason: reason,
			}},
		})
		if err != nil {
			t.Fatalf("reason %d: GenerateResponse: %v", reason, err)
		}
		var response ocspResponseASN1
		if _, err := asn1.Unmarshal(responseDER, &response); err != nil {
			t.Fatalf("reason %d: decode: %v", reason, err)
		}
		var basic basicResponseASN1
		if _, err := asn1.Unmarshal(response.ResponseBytes.Response, &basic); err != nil {
			t.Fatalf("reason %d: basic decode: %v", reason, err)
		}
		var data responseDataASN1
		if _, err := asn1.Unmarshal(basic.TBS.FullBytes, &data); err != nil {
			t.Fatalf("reason %d: data decode: %v", reason, err)
		}
		status := data.Responses[0].CertStatus
		if len(status.FullBytes) == 0 || status.FullBytes[0] != 0xa1 {
			t.Fatalf("reason %d: status = %x", reason, status.FullBytes)
		}
		var revokedTime asn1.RawValue
		rest, err := asn1.Unmarshal(status.Bytes, &revokedTime)
		if err != nil {
			t.Fatalf("reason %d: revoked decode: %v", reason, err)
		}
		if revokedTime.Tag != asn1.TagGeneralizedTime {
			t.Errorf("reason %d: revocation time tag = %d", reason, revokedTime.Tag)
		}
		if len(rest) != 0 {
			t.Errorf("reason %d: reasonCode present: %x", reason, rest)
		}
	}
}

func TestErrorResponse(t *testing.T) {
	der, err := GenerateErrorResponse(ResponseUnauthorized)
	if err != nil {
		t.Fatal(err)
	}
	if string(der) != string([]byte{0x30, 0x03, 0x0a, 0x01, 0x06}) {
		t.Errorf("error response = %x", der)
	}
	if _, err := GenerateErrorResponse(ResponseSuccessful); err == nil {
		t.Error("successful error response accepted")
	}
}

func TestRejectNoQueries(t *testing.T) {
	der, err := asn1.Marshal(ocspRequestASN1{TBS: tbsRequestASN1{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequest(der); err == nil {
		t.Error("empty request accepted")
	}
}

func TestRejectCriticalExtension(t *testing.T) {
	_, _, caCert, _, _, _ := makeCertificates(t)
	der := buildRequest(t, caCert, []byte{1})
	var request ocspRequestASN1
	if _, err := asn1.Unmarshal(der, &request); err != nil {
		t.Fatal(err)
	}
	request.TBS.Extensions = append(request.TBS.Extensions,
		pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{0x05, 0x00}})
	modified, err := asn1.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequest(modified); err == nil {
		t.Error("critical extension accepted")
	}
}

// TestNextUpdateIsExplicit guards the [0] EXPLICIT wrapper, which
// encoding/asn1 does not add for asn1.RawValue fields.
func TestNextUpdateIsExplicit(t *testing.T) {
	_, _, caCert, signerKey, _, signerCert := makeCertificates(t)
	request, err := ParseRequest(buildRequest(t, caCert, []byte("0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}

	type singleWire struct {
		CertID     asn1.RawValue
		CertStatus asn1.RawValue
		ThisUpdate asn1.RawValue
		NextUpdate asn1.RawValue `asn1:"optional"`
	}
	type dataWire struct {
		ResponderID asn1.RawValue
		ProducedAt  asn1.RawValue
		Responses   []singleWire
	}

	generate := func(minutes uint32) singleWire {
		responseDER, err := GenerateResponse(request, Params{
			SignerCertificate: signerCert,
			Signer:            signerKey,
			Statuses:          []StatusInfo{{Status: StatusGood}},
			NextUpdateMinutes: minutes,
		})
		if err != nil {
			t.Fatal(err)
		}
		var response ocspResponseASN1
		if _, err := asn1.Unmarshal(responseDER, &response); err != nil {
			t.Fatal(err)
		}
		var basic basicResponseASN1
		if _, err := asn1.Unmarshal(response.ResponseBytes.Response, &basic); err != nil {
			t.Fatal(err)
		}
		var data dataWire
		if _, err := asn1.Unmarshal(basic.TBS.FullBytes, &data); err != nil {
			t.Fatal(err)
		}
		if len(data.Responses) != 1 {
			t.Fatalf("responses = %d", len(data.Responses))
		}
		return data.Responses[0]
	}

	single := generate(10)
	next := single.NextUpdate
	if next.Class != 2 || next.Tag != 0 || !next.IsCompound {
		t.Fatalf("nextUpdate = class %d tag %d compound %v", next.Class, next.Tag, next.IsCompound)
	}
	var inner asn1.RawValue
	if rest, err := asn1.Unmarshal(next.Bytes, &inner); err != nil || len(rest) != 0 ||
		inner.Tag != asn1.TagGeneralizedTime {
		t.Fatalf("nextUpdate inner = %v %v", inner, err)
	}

	single = generate(0)
	if len(single.NextUpdate.FullBytes) != 0 || single.NextUpdate.Tag != 0 {
		t.Errorf("nextUpdate present with zero minutes: %v", single.NextUpdate)
	}
}

// derTLV builds one DER TLV with a minimal length encoding.
func derTLV(tag byte, content []byte) []byte {
	header := []byte{tag}
	switch length := len(content); {
	case length < 0x80:
		header = append(header, byte(length))
	case length < 0x100:
		header = append(header, 0x81, byte(length))
	default:
		header = append(header, 0x82, byte(length>>8), byte(length))
	}
	return append(header, content...)
}

// rawOCSPRequest builds a request around one fixed CertID.  The struct-based
// builder cannot encode the explicit [0]/[1] wrappers of version and
// requestorName, so those fields are supplied as pre-encoded DER.
func rawOCSPRequest(t *testing.T, hashOID asn1.ObjectIdentifier, version, requestorName []byte) []byte {
	t.Helper()
	certID, err := asn1.Marshal(certIDASN1{
		HashAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  hashOID,
			Parameters: asn1.RawValue{FullBytes: []byte{0x05, 0x00}},
		},
		IssuerNameHash: make([]byte, 20),
		IssuerKeyHash:  make([]byte, 20),
		SerialNumber:   big.NewInt(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	requestList := derTLV(0x30, derTLV(0x30, certID))
	tbs := append(append(append([]byte(nil), version...), requestorName...), requestList...)
	return derTLV(0x30, derTLV(0x30, tbs))
}

func TestParseRequestVersionAndRequestorName(t *testing.T) {
	sha1OID := asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	validVersion := []byte{0xa0, 0x03, 0x02, 0x01, 0x00}
	if _, err := ParseRequest(rawOCSPRequest(t, sha1OID, validVersion, nil)); err != nil {
		t.Fatalf("version v1 rejected: %v", err)
	}
	if _, err := ParseRequest(rawOCSPRequest(t, sha1OID, []byte{0xa0, 0x03, 0x02, 0x01, 0x01}, nil)); err == nil {
		t.Error("version v2 accepted")
	}
	if _, err := ParseRequest(rawOCSPRequest(t, sha1OID, []byte{0xa0, 0x02, 0x05, 0x00}, nil)); err == nil {
		t.Error("malformed version accepted")
	}

	// requestorName [1] EXPLICIT rfc822Name "a@b".
	validName := []byte{0xa1, 0x05, 0x81, 0x03, 'a', '@', 'b'}
	if _, err := ParseRequest(rawOCSPRequest(t, sha1OID, nil, validName)); err != nil {
		t.Fatalf("rfc822Name requestor rejected: %v", err)
	}
	invalidNames := []struct {
		name string
		der  []byte
	}{
		{"GeneralName tag 9", []byte{0xa1, 0x02, 0x89, 0x00}},
		{"non-GeneralName INTEGER", []byte{0xa1, 0x03, 0x02, 0x01, 0x00}},
	}
	for _, test := range invalidNames {
		if _, err := ParseRequest(rawOCSPRequest(t, sha1OID, nil, test.der)); err == nil {
			t.Errorf("requestorName with %s accepted", test.name)
		}
	}
}

func TestRejectUnsupportedCertIDHash(t *testing.T) {
	md5OID := asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}
	_, err := ParseRequest(rawOCSPRequest(t, md5OID, nil, nil))
	if err == nil || !errors.Is(err, ErrRequestDecode) {
		t.Fatalf("unsupported hash: err = %v, want ErrRequestDecode", err)
	}
}
