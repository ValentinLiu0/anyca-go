/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

// Package server implements the AnyCA network service: the HTTP transport,
// the OCSP responder and the periodic CRL scheduler.  It is an application
// layer on top of pkg/core and pkg/ocsp; the core remains usable without it.
package server

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/core"
)

const (
	// maxReceivedPayloadSize bounds an OCSP request body or decoded URI.
	maxReceivedPayloadSize = 10 * 1024
	// defaultHTTPTimeout bounds header reads, request reads, response
	// writes and idle keep-alive connections.  Without it a slow or stalled
	// peer holds a connection slot (and a handler goroutine) indefinitely.
	defaultHTTPTimeout = 3 * time.Second
	// defaultMaxConnections applies when max_connections is zero.
	defaultMaxConnections = 1024
	// defaultRequestsPerSecond applies when requests_per_second is zero.
	defaultRequestsPerSecond = 1000
	// fdLimitOverhead is reserved for internal descriptors, matching the C
	// server's fd accounting.
	fdLimitOverhead = 16
	// maxHeaderBytes bounds request headers; the OCSP transport needs only a
	// few hundred bytes.
	maxHeaderBytes = 64 * 1024
	// rateClientSlots is the number of per-client token buckets.
	rateClientSlots = 256
	// rateClientAddressSize truncates a stored client address.
	rateClientAddressSize = 64
	// caRefreshInterval is how often the server reloads CA configuration in
	// the background.  OCSP request handling uses the cached snapshot and
	// never performs HSM work just to look up a CA.
	caRefreshInterval = time.Second
	// drainTimeout bounds how long shutdown waits for in-flight requests.
	drainTimeout = 5 * time.Second

	ocspURIPrefix = "/ocsp/"
	acmeURIPrefix = "/acme/"
)

// Server is one HTTP server bound to a Core.  Create it with New and run it
// with ListenAndServe.
type Server struct {
	core      *core.Core
	logger    *slog.Logger
	responder *responder
	limiter   *rateLimiter
	http      *http.Server

	address           string
	port              uint16
	maxConnections    uint32
	requestsPerSecond uint32
	requestBurst      uint32
	tlsConfig         *tls.Config
	trustedProxies    []netip.Prefix

	// handlerMu serializes request admission with drain, so the WaitGroup is
	// never Added to after Wait begins.
	handlerMu sync.Mutex
	draining  bool
	handlers  sync.WaitGroup
}

// New prepares the HTTP transport from the configured listening address,
// port and availability limits.  The HTTP service probes the store and the
// HSM while serving, so the Core must already be open.
func New(runtime *core.Core, cfg *config.Config, logger *slog.Logger) (*Server, error) {
	if runtime == nil || cfg == nil {
		return nil, errors.New("invalid HTTP server configuration")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	maxConnections := cfg.HTTP.MaxConnections
	if maxConnections == 0 {
		maxConnections = defaultMaxConnections
	}
	if maxConnections > math.MaxUint32-fdLimitOverhead {
		maxConnections = math.MaxUint32 - fdLimitOverhead
	}
	requestsPerSecond := cfg.HTTP.RequestsPerSecond
	if requestsPerSecond == 0 {
		requestsPerSecond = defaultRequestsPerSecond
	}
	requestBurst := cfg.HTTP.RequestBurst
	if requestBurst == 0 {
		if requestsPerSecond > math.MaxUint32/2 {
			requestBurst = math.MaxUint32
		} else {
			requestBurst = requestsPerSecond * 2
		}
	}

	trustedProxies, err := trustedProxyPrefixes(cfg.HTTP.TrustedProxies)
	if err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if cfg.HTTP.TLSCertFile != "" || cfg.HTTP.TLSKeyFile != "" {
		if cfg.HTTP.TLSCertFile == "" || cfg.HTTP.TLSKeyFile == "" {
			return nil, errors.New("http.tls_cert_file and http.tls_key_file must be set together")
		}
		certificate, err := tls.LoadX509KeyPair(cfg.HTTP.TLSCertFile, cfg.HTTP.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("cannot load the TLS key pair: %w", err)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
		}
	}

	server := &Server{
		core:              runtime,
		logger:            logger,
		responder:         newResponder(runtime, logger),
		limiter:           newRateLimiter(requestsPerSecond, requestBurst, logger),
		address:           net.JoinHostPort(cfg.HTTP.Address, strconv.Itoa(int(cfg.HTTP.Port))),
		port:              cfg.HTTP.Port,
		maxConnections:    maxConnections,
		requestsPerSecond: requestsPerSecond,
		requestBurst:      requestBurst,
		tlsConfig:         tlsConfig,
		trustedProxies:    trustedProxies,
	}
	server.http = &http.Server{
		Handler:           server,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
		ReadHeaderTimeout: defaultHTTPTimeout,
		ReadTimeout:       defaultHTTPTimeout,
		WriteTimeout:      defaultHTTPTimeout,
		IdleTimeout:       defaultHTTPTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		TLSConfig:         tlsConfig,
	}
	return server, nil
}

// Address returns the listening address in host:port form.
func (s *Server) Address() string { return s.address }

// ListenAndServe binds the listening socket and serves until ctx is canceled
// or the service loop fails.  A clean shutdown returns nil.
func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.address)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", s.address, err)
	}
	limited := newLimitListener(listener, maxConnectionsInt(s.maxConnections))

	scheme := "HTTP"
	if s.tlsConfig != nil {
		scheme = "HTTPS"
	}
	s.logger.Info(fmt.Sprintf("%s server listening on port %d (max %d connections, %d requests/s, burst %d)",
		scheme, s.port, s.maxConnections, s.requestsPerSecond, s.requestBurst))

	served := make(chan error, 1)
	go func() {
		if s.tlsConfig != nil {
			// The key pair was loaded and validated by New; empty file names
			// tell ServeTLS to use TLSConfig.Certificates and to enable
			// HTTP/2 in the same way as a file-based configuration.
			served <- s.http.ServeTLS(limited, "", "")
			return
		}
		served <- s.http.Serve(limited)
	}()

	refreshCtx, stopRefresh := context.WithCancel(ctx)
	defer stopRefresh()
	go s.refreshLoop(refreshCtx)

	select {
	case err := <-served:
		// Stop admitting requests before the caller releases the Core; a
		// handler may still be using it.
		if !s.drainHandlers(drainTimeout) {
			return fmt.Errorf("HTTP shutdown timed out waiting for in-flight requests")
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.http.Shutdown(shutdownCtx)
		cancel()
		if err != nil {
			_ = s.http.Close()
		}
		if !s.drainHandlers(drainTimeout) {
			return fmt.Errorf("HTTP shutdown timed out waiting for in-flight requests")
		}
		if serveErr := <-served; serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
	}

	s.logger.Info("HTTP server stopped")
	return nil
}

// refreshLoop keeps the cached CA snapshot current without doing store or
// HSM work on the OCSP request path.
func (s *Server) refreshLoop(ctx context.Context) {
	ticker := time.NewTicker(caRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// RefreshIfDue honours the partial-load backoff, so a CA that
			// keeps failing (wrong PIN, offline token) is not retried every
			// second.
			if err := s.core.RefreshIfDue(); err != nil {
				s.logger.Warn("CA refresh failed", "error", err)
			}
		}
	}
}

// beginRequest admits one request unless the server is draining.
func (s *Server) beginRequest() bool {
	s.handlerMu.Lock()
	defer s.handlerMu.Unlock()
	if s.draining {
		return false
	}
	s.handlers.Add(1)
	return true
}

// drainHandlers rejects new requests and waits for the running ones.  It must
// run before the Core is closed.  The wait is bounded because a PKCS #11 call
// inside a handler may be stuck in a way this service cannot interrupt; the
// caller can then log and terminate instead of hanging forever.
func (s *Server) drainHandlers(timeout time.Duration) bool {
	s.handlerMu.Lock()
	s.draining = true
	s.handlerMu.Unlock()

	done := make(chan struct{})
	go func() {
		s.handlers.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return true
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// ServeHTTP routes one request.  Every transaction counts against the
// per-client token bucket, matching the C server.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "anyca-server")
	if !s.beginRequest() {
		s.writeStatus(w, http.StatusServiceUnavailable)
		return
	}
	defer s.handlers.Done()

	if r.Method == http.MethodConnect {
		// A CONNECT tunnel never reaches the HTTP handler in the C server;
		// drop the connection instead of occupying a slot without a token.
		s.logger.Warn("Rejecting CONNECT request")
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		s.writeStatus(w, http.StatusMethodNotAllowed)
		return
	}

	if !s.limiter.allow(s.clientAddress(r)) {
		s.writeStatus(w, http.StatusServiceUnavailable)
		return
	}

	path := r.URL.Path
	if strings.HasPrefix(path, ocspURIPrefix) {
		s.handleOCSP(w, r, path)
		return
	}
	if strings.HasPrefix(path, acmeURIPrefix) {
		s.logger.Warn(fmt.Sprintf("ACME request is not implemented (URI length: %d)", len(path)))
		s.writeStatus(w, http.StatusNotImplemented)
		return
	}

	// The URI is attacker-controlled; log its length only.
	s.logger.Debug(fmt.Sprintf("Unknown URI (length: %d)", len(path)))
	s.writeStatus(w, http.StatusBadRequest)
}

// handleOCSP serves GET and POST requests below /ocsp/.
func (s *Server) handleOCSP(w http.ResponseWriter, r *http.Request, path string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		s.logger.Debug("Unsupported OCSP method", "method", r.Method)
		s.writeStatus(w, http.StatusMethodNotAllowed)
		return
	}

	endpoint, encodedRequest := splitOCSPPath(path)
	if endpoint == "" {
		s.sendOCSPError(w, wireMalformedRequest)
		return
	}
	// Bound the endpoint for GET and POST alike.  A GET request has no body
	// limit that would otherwise cap this attacker-controlled path segment.
	// The limit matches the CA configuration validator so every storeable
	// endpoint is routable.
	if len(endpoint) >= ca.MaxEndpointLength {
		s.sendOCSPError(w, wireMalformedRequest)
		return
	}

	if r.Method == http.MethodPost {
		// A chunked or length-less POST would otherwise hang the
		// transaction with no response.
		if len(r.TransferEncoding) > 0 {
			s.logger.Warn("Chunked OCSP POST is not supported")
			s.writeStatus(w, http.StatusNotImplemented)
			return
		}
		if _, present := r.Header["Content-Length"]; !present {
			s.logger.Warn("OCSP POST without Content-Length")
			s.writeStatus(w, http.StatusLengthRequired)
			return
		}

		body, tooLarge, err := readPayload(r.Body)
		if err != nil {
			s.sendOCSPError(w, wireInternalError)
			return
		}
		if tooLarge {
			s.logger.Warn(fmt.Sprintf("HTTP body exceeds %d bytes", maxReceivedPayloadSize))
			s.writeStatus(w, http.StatusRequestEntityTooLarge)
			return
		}
		if len(body) == 0 {
			s.logger.Debug("Invalid HTTP POST body")
			s.sendOCSPError(w, wireMalformedRequest)
			return
		}
		s.respondOCSP(w, r, endpoint, body)
		return
	}

	request, ok := decodeOCSPRequest(encodedRequest)
	if !ok {
		s.logger.Warn("Invalid Base64 OCSP request in URI")
		s.sendOCSPError(w, wireMalformedRequest)
		return
	}
	s.logger.Debug(fmt.Sprintf("Decoded OCSP request from URI: %d bytes", len(request)))
	s.respondOCSP(w, r, endpoint, request)
}

// splitOCSPPath splits /ocsp/<endpoint>[/<request>] into the endpoint and
// the encoded request.  The request is nil when the separator is absent.
func splitOCSPPath(path string) (string, []byte) {
	rest := path[len(ocspURIPrefix):]
	if separator := strings.IndexByte(rest, '/'); separator >= 0 {
		return rest[:separator], []byte(rest[separator+1:])
	}
	return rest, nil
}

// decodeOCSPRequest decodes the Base64 OCSP request of a GET URI.  The C
// server's URI handling turns '+' into ' ', so spaces are restored first.
func decodeOCSPRequest(request []byte) ([]byte, bool) {
	if len(request) == 0 {
		return nil, false
	}
	normalized := make([]byte, len(request))
	for index, value := range request {
		if value == ' ' {
			value = '+'
		}
		normalized[index] = value
	}
	decoded, ok := decodeBase64Strict(normalized)
	if !ok || len(decoded) == 0 || len(decoded) > maxReceivedPayloadSize {
		return nil, false
	}
	return decoded, true
}

// decodeBase64Strict decodes standard padded Base64 and rejects whitespace,
// URL-safe characters and non-canonical trailing bits, like the C utility.
func decodeBase64Strict(text []byte) ([]byte, bool) {
	if len(text) == 0 || len(text)%4 != 0 {
		return nil, false
	}
	padding := 0
	for padding < 2 && padding < len(text) && text[len(text)-1-padding] == '=' {
		padding++
	}
	for index := 0; index+padding < len(text); index++ {
		if base64Value(text[index]) < 0 {
			return nil, false
		}
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(text))
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func base64Value(character byte) int {
	switch {
	case character >= 'A' && character <= 'Z':
		return int(character - 'A')
	case character >= 'a' && character <= 'z':
		return int(character-'a') + 26
	case character >= '0' && character <= '9':
		return int(character-'0') + 52
	case character == '+':
		return 62
	case character == '/':
		return 63
	}
	return -1
}

// readPayload reads at most maxReceivedPayloadSize bytes and reports whether
// the body exceeded the limit.
func readPayload(body io.Reader) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxReceivedPayloadSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxReceivedPayloadSize {
		return nil, true, nil
	}
	return data, false, nil
}

// respondOCSP generates and sends one OCSP response, mapping responder
// failures to wire errors.  The request context bounds store lookups and the
// wait for the HSM operation gate; the HSM call itself is not interruptible.
func (s *Server) respondOCSP(w http.ResponseWriter, r *http.Request, endpoint string, request []byte) {
	ctx, cancel := context.WithTimeout(r.Context(), defaultHTTPTimeout)
	defer cancel()
	response, status := s.responder.generate(ctx, endpoint, request)
	if status != responderOK {
		if ctx.Err() != nil {
			// The client can retry later; an OCSP error response is more
			// useful than an HTTP-level failure, which many clients treat as
			// fatal rather than as a transient condition.
			// The handler context starts after the body is read, whereas the
			// server's WriteTimeout starts with the request header, so its
			// deadline may already have passed.  Extend it for this error
			// response; otherwise the client sees a reset instead of tryLater.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(defaultHTTPTimeout))
			s.logger.Warn("OCSP request timed out", "endpoint", sanitizeEndpoint(endpoint))
			s.sendOCSPError(w, wireTryLater)
			return
		}
		switch status {
		case responderRequestDecode:
			s.sendOCSPError(w, wireMalformedRequest)
		case responderCANotFound, responderUnauthorized:
			s.sendOCSPError(w, wireUnauthorized)
		default:
			s.sendOCSPError(w, wireInternalError)
		}
		return
	}
	s.sendOCSPResponse(w, response)
}

// sendOCSPResponse sends a DER OCSP response.
func (s *Server) sendOCSPResponse(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// sendOCSPError sends a DER OCSPResponse carrying only an error
// responseStatus.  A failure to build it becomes HTTP 500.
func (s *Server) sendOCSPError(w http.ResponseWriter, wire wireError) {
	response, ok := s.responder.generateError(wire)
	if !ok {
		s.writeStatus(w, http.StatusInternalServerError)
		return
	}
	s.sendOCSPResponse(w, response)
}

// writeStatus sends an empty HTML error response, as the C server does not
// expose libwebsockets' default error page.
func (s *Server) writeStatus(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

// clientAddress returns the rate-limiting identity for one request.  It is
// the peer address unless the peer is a configured trusted proxy and the
// request carries a well-formed X-Forwarded-For header.  In that case the
// rightmost address that is not itself a trusted proxy is the client, so a
// client cannot spoof its identity by prepending header entries.
func (s *Server) clientAddress(r *http.Request) string {
	direct := clientAddress(r.RemoteAddr)
	if len(s.trustedProxies) == 0 {
		return direct
	}
	peer, err := netip.ParseAddr(direct)
	if err != nil {
		return direct
	}
	peer = peer.Unmap()
	if !s.isTrustedProxy(peer) {
		return direct
	}
	addresses, ok := parseForwardedAddresses(r.Header.Values("X-Forwarded-For"))
	if !ok {
		return direct
	}
	for index := len(addresses) - 1; index >= 0; index-- {
		if !s.isTrustedProxy(addresses[index]) {
			return addresses[index].String()
		}
	}
	// Every hop is a trusted proxy; the leftmost entry is the original
	// client.
	return addresses[0].String()
}

func (s *Server) isTrustedProxy(address netip.Addr) bool {
	// A scoped IPv6 peer (fe80::1%eth0) never matches an unscoped prefix;
	// the zone identifies the local interface, not the client.
	address = address.Unmap().WithZone("")
	for _, prefix := range s.trustedProxies {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// trustedProxyPrefixes parses "trusted_proxies" entries.  Both a single
// address and a CIDR prefix are accepted; IPv4-mapped IPv6 prefixes are
// reduced to their IPv4 form so they match ordinary IPv4 peers.
func trustedProxyPrefixes(entries []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		prefix, err := parseTrustedProxy(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid http.trusted_proxies entry %q: %w", entry, err)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func parseTrustedProxy(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		if prefix.Addr().Zone() != "" {
			return netip.Prefix{}, errors.New("an address zone is not supported")
		}
		if prefix.Addr().Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, errors.New("invalid IPv4-mapped prefix length")
			}
			return netip.PrefixFrom(prefix.Addr().Unmap(), bits).Masked(), nil
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	if address.Zone() != "" {
		return netip.Prefix{}, errors.New("an address zone is not supported")
	}
	address = address.Unmap()
	bits := 128
	if address.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(address, bits), nil
}

// parseForwardedAddresses parses X-Forwarded-For values in order.  Each entry
// is an IP address, optionally with a port for proxies that add one.  A
// malformed entry invalidates the whole header, so the caller falls back to
// the peer address instead of trusting a partially parsed chain.
func parseForwardedAddresses(values []string) ([]netip.Addr, bool) {
	var addresses []netip.Addr
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				return nil, false
			}
			address, ok := parseForwardedAddress(item)
			if !ok {
				return nil, false
			}
			addresses = append(addresses, address)
		}
	}
	return addresses, len(addresses) != 0
}

func parseForwardedAddress(text string) (netip.Addr, bool) {
	if address, err := netip.ParseAddr(text); err == nil {
		if address.Zone() != "" {
			return netip.Addr{}, false
		}
		return address.Unmap(), true
	}
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
		text = text[1 : len(text)-1]
	}
	host, _, err := net.SplitHostPort(text)
	if err != nil {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Zone() != "" {
		return netip.Addr{}, false
	}
	return address.Unmap(), true
}

// clientAddress returns the peer address without its port, matching the C
// server's per-IP buckets.
func clientAddress(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	if remoteAddr == "" {
		return "unknown"
	}
	return remoteAddr
}

// rateClient is one per-client token bucket.
type rateClient struct {
	address string
	tokens  float64
	last    int64
	warned  int64
	used    uint64
}

// rateLimiter holds per-client token buckets.  A global bucket would let one
// client exhaust the allowance for everyone else.  A full table evicts the
// least recently used client.
type rateLimiter struct {
	mu        sync.Mutex
	clients   [rateClientSlots]*rateClient
	clock     uint64
	perSecond float64
	burst     float64
	logger    *slog.Logger
}

func newRateLimiter(perSecond, burst uint32, logger *slog.Logger) *rateLimiter {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &rateLimiter{
		perSecond: float64(perSecond),
		burst:     float64(burst),
		logger:    logger,
	}
}

// allow takes one token from the bucket of the requesting client.  The
// bucket starts full and refills at perSecond, capped at burst.  A clock that
// moves backwards simply does not refill the bucket.
func (l *rateLimiter) allow(address string) bool {
	if address == "" {
		address = "unknown"
	}
	if len(address) >= rateClientAddressSize {
		address = address[:rateClientAddressSize-1]
	}
	now := time.Now().Unix()

	l.mu.Lock()
	defer l.mu.Unlock()

	client := l.clientLocked(address)
	l.clock++
	client.used = l.clock

	if client.last == 0 {
		client.last = now
		client.tokens = l.burst
	} else if now != client.last {
		elapsed := float64(now - client.last)
		if elapsed > 0 {
			client.tokens += l.perSecond * elapsed
			if client.tokens > l.burst {
				client.tokens = l.burst
			}
		}
		client.last = now
	}

	if client.tokens < 1.0 {
		if client.warned != now {
			client.warned = now
			l.logger.Warn(fmt.Sprintf("HTTP request rate limit exceeded for %s", address))
		}
		return false
	}
	client.tokens--
	return true
}

func (l *rateLimiter) clientLocked(address string) *rateClient {
	freeIndex := -1
	var oldest *rateClient
	for index := 0; index < rateClientSlots; index++ {
		client := l.clients[index]
		if client == nil {
			if freeIndex < 0 {
				freeIndex = index
			}
			continue
		}
		if client.address == address {
			return client
		}
		if oldest == nil || client.used < oldest.used {
			oldest = client
		}
	}

	var client *rateClient
	if freeIndex >= 0 {
		client = &rateClient{}
		l.clients[freeIndex] = client
	} else {
		client = oldest
	}
	client.address = address
	client.tokens = l.burst
	client.last = 0
	client.warned = 0
	client.used = 0
	return client
}

// limitListener caps the number of accepted connections using a counter and
// condition variable, so even an absurd max_connections allocates nothing.
type limitListener struct {
	net.Listener
	mu     sync.Mutex
	cond   *sync.Cond
	active int
	limit  int
	closed bool
}

// maxConnectionsInt converts the configured uint32 connection limit without
// overflowing int on 32-bit platforms.
func maxConnectionsInt(value uint32) int {
	maxInt := uint64(^uint(0) >> 1)
	if uint64(value) > maxInt {
		return int(maxInt)
	}
	return int(value)
}

func newLimitListener(listener net.Listener, limit int) net.Listener {
	if limit < 1 {
		limit = 1
	}
	limited := &limitListener{Listener: listener, limit: limit}
	limited.cond = sync.NewCond(&limited.mu)
	return limited
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	for l.active >= l.limit && !l.closed {
		l.cond.Wait()
	}
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	l.active++
	l.mu.Unlock()

	conn, err := l.Listener.Accept()
	if err != nil {
		l.release()
		return nil, err
	}
	return &limitConn{Conn: conn, listener: l}, nil
}

func (l *limitListener) release() {
	l.mu.Lock()
	if l.active > 0 {
		l.active--
	}
	l.cond.Signal()
	l.mu.Unlock()
}

func (l *limitListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.cond.Broadcast()
	l.mu.Unlock()
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	listener *limitListener
	once     sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.listener.release)
	return err
}
