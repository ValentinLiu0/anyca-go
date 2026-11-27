/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"context"
	"crypto"
	"errors"
	"log/slog"

	"github.com/ValentinLiu0/anyca/pkg/core"
	"github.com/ValentinLiu0/anyca/pkg/ocsp"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

// responderStatus mirrors the result of the C OCSP responder.  The zero value
// is success.
type responderStatus int

const (
	responderOK responderStatus = iota
	responderArgument
	responderRequestDecode
	responderCANotFound
	responderUnauthorized
	responderSigner
	responderSign
	responderResponseEncode
	responderUnknown
)

// wireError is an error reported to an OCSP client in an OCSPResponse.
type wireError int

const (
	wireMalformedRequest wireError = iota
	wireInternalError
	wireUnauthorized
	wireTryLater
)

// queryResult is the outcome of resolving one query.
type queryResult int

const (
	queryOK queryResult = iota
	queryMalformed
	queryError
)

// responder turns OCSP requests into signed responses using the CA state
// owned by a Core.
type responder struct {
	core   *core.Core
	logger *slog.Logger
}

func newResponder(runtime *core.Core, logger *slog.Logger) *responder {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &responder{core: runtime, logger: logger}
}

// generate builds a DER-encoded OCSP response for one request.  The endpoint
// selects the CA; each query is answered GOOD, REVOKED or UNKNOWN from the
// store.  A CertID whose issuer hashes do not match the CA is UNKNOWN.  A
// CertID that omits issuerKeyHash (some certutil configurations do) is
// matched on issuerNameHash alone; a mismatch is still UNKNOWN, not an
// unauthorized response for the whole request.
func (r *responder) generate(ctx context.Context, endpoint string, requestDER []byte) ([]byte, responderStatus) {
	if endpoint == "" || len(requestDER) == 0 {
		r.logger.Error("Invalid OCSP responder arguments")
		return nil, responderArgument
	}

	runtime := r.core.CAByEndpointCached(endpoint)
	if runtime == nil {
		r.logger.Warn("No CA matches the OCSP endpoint",
			"endpoint", sanitizeEndpoint(endpoint))
		return nil, responderCANotFound
	}
	if runtime.StoreID == 0 {
		r.logger.Error("CA has no store identity", "ca", runtime.Name)
		return nil, responderUnknown
	}

	request, err := ocsp.ParseRequest(requestDER)
	if err != nil {
		if errors.Is(err, ocsp.ErrRequestDecode) {
			r.logger.Warn("Cannot decode the OCSP request", "ca", runtime.Name)
			return nil, responderRequestDecode
		}
		r.logger.Error("Failed to parse the OCSP request", "ca", runtime.Name, "error", err)
		return nil, responderUnknown
	}
	count := request.QueryCount()
	if count == 0 {
		r.logger.Error("OCSP request contains no queries", "ca", runtime.Name)
		return nil, responderRequestDecode
	}

	statuses := make([]ocsp.StatusInfo, count)
	database := r.core.Store()
	for index := 0; index < count; index++ {
		result, status := r.queryStatus(ctx, database, request, index, runtime)
		switch result {
		case queryMalformed:
			return nil, responderRequestDecode
		case queryError:
			return nil, responderUnknown
		}
		statuses[index] = status
	}

	signer, algorithm, status := r.signer(ctx, runtime, request)
	if status != responderOK {
		return nil, status
	}
	der, err := ocsp.GenerateResponse(request, ocsp.Params{
		SignerCertificate:  runtime.CA.SignerCertificate(),
		Signer:             signer,
		Statuses:           statuses,
		NextUpdateMinutes:  runtime.OCSPUpdatePeriodMin,
		SignatureAlgorithm: algorithm,
	})
	if err != nil {
		switch {
		case errors.Is(err, ocsp.ErrRequestDecode):
			return nil, responderRequestDecode
		case errors.Is(err, ocsp.ErrSign):
			return nil, responderSign
		case errors.Is(err, ocsp.ErrResponseEncode):
			return nil, responderResponseEncode
		default:
			return nil, responderUnknown
		}
	}
	return der, responderOK
}

// queryStatus resolves one query against the CA's store: not issued ->
// UNKNOWN, revoked -> REVOKED, otherwise GOOD.
func (r *responder) queryStatus(ctx context.Context, database *store.Store, request *ocsp.Request, index int, runtime *core.ManagedCA) (queryResult, ocsp.StatusInfo) {
	status := ocsp.StatusInfo{Status: ocsp.StatusUnknown}

	id, err := request.CertID(index)
	if err != nil {
		r.logger.Warn("OCSP query has no valid CertID", "ca", runtime.Name, "query", index)
		return queryMalformed, status
	}
	if len(id.IssuerKeyHash) == 0 {
		// RFC 6960 requires issuerKeyHash, but some clients omit it.  Match
		// on the issuer name hash rather than failing the whole response;
		// this endpoint already selects the CA.
		if !runtime.CA.IssuerNameMatches(id.Hash, id.IssuerNameHash) {
			return queryOK, status
		}
	} else if !runtime.CA.IssuerMatches(id.Hash, id.IssuerNameHash, id.IssuerKeyHash) {
		return queryOK, status
	}

	serial, err := request.Serial(index)
	if err != nil {
		r.logger.Warn("OCSP query has no valid certificate serial",
			"ca", runtime.Name, "query", index)
		return queryMalformed, status
	}
	if err := x509util.ValidateSerial(serial); err != nil {
		// A serial that cannot belong to an X.509 certificate (for example
		// zero) makes the query malformed; returning internalError would
		// report a responder failure instead.
		r.logger.Warn("OCSP query has an invalid certificate serial",
			"ca", runtime.Name, "query", index)
		return queryMalformed, status
	}
	record, err := database.LookupCertificateStatusContext(ctx, runtime.StoreID, serial)
	if err != nil {
		r.logger.Error("Failed to look up an issued certificate",
			"ca", runtime.Name, "error", err)
		return queryError, status
	}
	if !record.Recorded {
		return queryOK, status
	}
	if record.Revocation != nil {
		status.Status = ocsp.StatusRevoked
		status.RevokedAt = record.Revocation.RevokedAt
		status.Reason = record.Revocation.Reason
		return queryOK, status
	}
	status.Status = ocsp.StatusGood
	return queryOK, status
}

// signer selects the response signature algorithm from the request
// preference or the signer key type and checks that the signer is authorized
// for this CA.
func (r *responder) signer(ctx context.Context, runtime *core.ManagedCA, request *ocsp.Request) (crypto.Signer, ocsp.SignatureAlgorithm, responderStatus) {
	if runtime.CA.SignerCertificate() == nil || runtime.OCSPSignerKeyLabel == "" {
		r.logger.Error("CA has no OCSP signing certificate or key label",
			"ca", runtime.Name)
		return nil, ocsp.SignatureDefault, responderSigner
	}
	if !runtime.CA.OCSPSignerAuthorized() {
		r.logger.Error("OCSP signing certificate is not authorized for the CA",
			"ca", runtime.Name)
		return nil, ocsp.SignatureDefault, responderSigner
	}
	token := runtime.OCSPSignerToken()
	if token == nil {
		r.logger.Error("No OCSP signer token for the CA", "ca", runtime.Name)
		return nil, ocsp.SignatureDefault, responderSigner
	}
	signerType, err := ocsp.SignerTypeForCertificate(runtime.CA.SignerCertificate())
	if err != nil {
		r.logger.Error("Unsupported OCSP signer certificate",
			"ca", runtime.Name, "error", err)
		return nil, ocsp.SignatureDefault, responderSigner
	}
	supported := ocsp.SupportedAlgorithms(signerType)
	algorithm := request.PreferredSignatureFor(signerType, supported)
	if algorithm == ocsp.SignatureDefault {
		algorithm = ocsp.DefaultSignatureAlgorithm(signerType)
	}
	if algorithm == ocsp.SignatureDefault {
		r.logger.Error("No supported OCSP signature algorithm", "ca", runtime.Name)
		return nil, ocsp.SignatureDefault, responderSigner
	}
	signer, err := token.SignerContext(ctx, runtime.OCSPSignerKeyLabel)
	if err != nil {
		r.logger.Error("Cannot use the OCSP signing key",
			"ca", runtime.Name, "error", err)
		return nil, ocsp.SignatureDefault, responderSigner
	}
	return signer, algorithm, responderOK
}

// generateError builds a DER-encoded OCSPResponse carrying only an error
// responseStatus.
func (r *responder) generateError(wire wireError) ([]byte, bool) {
	status := ocsp.ResponseInternalError
	switch wire {
	case wireMalformedRequest:
		status = ocsp.ResponseMalformed
	case wireUnauthorized:
		status = ocsp.ResponseUnauthorized
	case wireTryLater:
		status = ocsp.ResponseTryLater
	}
	der, err := ocsp.GenerateErrorResponse(status)
	if err != nil {
		r.logger.Error("Failed to build the OCSP error response", "error", err)
		return nil, false
	}
	return der, true
}

// sanitizeEndpoint replaces control characters and truncates the value so a
// crafted endpoint cannot inject terminal escape sequences or fill the logs.
func sanitizeEndpoint(endpoint string) string {
	const maxLoggedEndpoint = 128
	if len(endpoint) > maxLoggedEndpoint {
		endpoint = endpoint[:maxLoggedEndpoint] + "..."
	}
	clean := []byte(endpoint)
	for index, value := range clean {
		if value < 0x20 || value == 0x7f {
			clean[index] = '?'
		}
	}
	return string(clean)
}
