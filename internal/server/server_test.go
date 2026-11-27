/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/core"
)

func newTestServer(t *testing.T) (*Server, *core.Core) {
	t.Helper()
	cfg := &config.Config{
		Store: config.StoreConfig{Path: filepath.Join(t.TempDir(), "store.db")},
		HTTP: config.HTTPConfig{
			Address:           "127.0.0.1",
			Port:              18080,
			MaxConnections:    8,
			RequestsPerSecond: 1000,
			RequestBurst:      2000,
		},
		HSMProviders: []config.HSMProvider{{Name: "test", Library: "/nonexistent"}},
	}
	runtime, err := core.Open(cfg, core.Options{})
	if err != nil {
		t.Fatalf("core.Open: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	server, err := New(runtime, cfg, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return server, runtime
}

func TestHTTPTimeouts(t *testing.T) {
	server, _ := newTestServer(t)
	if server.http.ReadHeaderTimeout != defaultHTTPTimeout ||
		server.http.ReadTimeout != defaultHTTPTimeout ||
		server.http.WriteTimeout != defaultHTTPTimeout ||
		server.http.IdleTimeout != defaultHTTPTimeout {
		t.Fatalf("HTTP timeouts = header %v read %v write %v idle %v, want %v",
			server.http.ReadHeaderTimeout, server.http.ReadTimeout,
			server.http.WriteTimeout, server.http.IdleTimeout, defaultHTTPTimeout)
	}
	if defaultHTTPTimeout != 3*time.Second {
		t.Fatalf("defaultHTTPTimeout = %v, want 3s", defaultHTTPTimeout)
	}
}

func TestSplitOCSPPath(t *testing.T) {
	endpoint, request := splitOCSPPath("/ocsp/root-ca")
	if endpoint != "root-ca" || request != nil {
		t.Errorf("no request: endpoint %q request %v", endpoint, request)
	}
	endpoint, request = splitOCSPPath("/ocsp/root-ca/AAEC")
	if endpoint != "root-ca" || string(request) != "AAEC" {
		t.Errorf("request: endpoint %q request %q", endpoint, request)
	}
	endpoint, request = splitOCSPPath("/ocsp/")
	if endpoint != "" || request != nil {
		t.Errorf("empty endpoint: endpoint %q request %v", endpoint, request)
	}
	endpoint, request = splitOCSPPath("/ocsp/ca/")
	if endpoint != "ca" || request == nil || len(request) != 0 {
		t.Errorf("trailing slash: endpoint %q request %v", endpoint, request)
	}
	// A standard Base64 request can contain '/'; only the first separator
	// after the endpoint starts the request.
	endpoint, request = splitOCSPPath("/ocsp/root-ca/TWlJAQ+/8=")
	if endpoint != "root-ca" || string(request) != "TWlJAQ+/8=" {
		t.Errorf("slash in request: endpoint %q request %q", endpoint, request)
	}
}

func TestDecodeOCSPRequest(t *testing.T) {
	decoded, ok := decodeOCSPRequest([]byte("+/8="))
	if !ok || !bytes.Equal(decoded, []byte{0xfb, 0xff}) {
		t.Errorf("+/8= -> %x %v", decoded, ok)
	}
	decoded, ok = decodeOCSPRequest([]byte(" /8="))
	if !ok || !bytes.Equal(decoded, []byte{0xfb, 0xff}) {
		t.Errorf("space -> %x %v", decoded, ok)
	}
	decoded, ok = decodeOCSPRequest([]byte("Zg=="))
	if !ok || string(decoded) != "f" {
		t.Errorf("Zg== -> %x %v", decoded, ok)
	}
	for _, input := range []string{"", "Zg ==", "Zh==", "!!!!", "Zg=", "Zg===", "Zg==\n"} {
		if _, ok := decodeOCSPRequest([]byte(input)); ok {
			t.Errorf("%q accepted", input)
		}
	}
}

func TestClientAddress(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:1234": "127.0.0.1",
		"[::1]:1234":     "::1",
		"127.0.0.1":      "127.0.0.1",
		"":               "unknown",
	}
	for input, want := range cases {
		if got := clientAddress(input); got != want {
			t.Errorf("clientAddress(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestHTTPStatuses(t *testing.T) {
	server, _ := newTestServer(t)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	cases := []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/", http.StatusBadRequest},
		{http.MethodGet, "/ocsp", http.StatusBadRequest},
		{http.MethodPut, "/ocsp/root-ca", http.StatusMethodNotAllowed},
		{http.MethodOptions, "/ocsp/root-ca", http.StatusMethodNotAllowed},
		{http.MethodGet, "/acme/foo", http.StatusNotImplemented},
		{http.MethodPost, "/acme/foo", http.StatusNotImplemented},
		{http.MethodDelete, "/acme/foo", http.StatusNotImplemented},
		{http.MethodGet, "/ocsp/", http.StatusOK},
		{http.MethodGet, "/ocsp/root-ca", http.StatusOK},
		{http.MethodGet, "/ocsp/root-ca/!!!!", http.StatusOK},
	}
	for _, test := range cases {
		request, err := http.NewRequest(test.method, httpServer.URL+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("%s %s: %v", test.method, test.path, err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != test.status {
			t.Errorf("%s %s: status %d, want %d", test.method, test.path,
				response.StatusCode, test.status)
		}
		if response.Header.Get("Server") != "anyca-server" {
			t.Errorf("%s %s: server header %q", test.method, test.path,
				response.Header.Get("Server"))
		}
		if test.path == "/" && len(body) != 0 {
			t.Errorf("400 body = %q", body)
		}
		if strings.HasPrefix(test.path, "/ocsp/") && test.status == http.StatusOK {
			if response.Header.Get("Content-Type") != "application/ocsp-response" {
				t.Errorf("%s: content type %q", test.path,
					response.Header.Get("Content-Type"))
			}
			if len(body) == 0 {
				t.Errorf("%s: empty OCSP body", test.path)
			}
		}
	}
}

func TestOCSPErrorStatuses(t *testing.T) {
	server, _ := newTestServer(t)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	malformed := []byte{0x30, 0x03, 0x0a, 0x01, 0x01}
	unauthorized := []byte{0x30, 0x03, 0x0a, 0x01, 0x06}

	for _, path := range []string{"/ocsp/", "/ocsp/root-ca", "/ocsp/root-ca/!!!!"} {
		response, err := http.Get(httpServer.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if !bytes.Equal(body, malformed) {
			t.Errorf("%s: body %x, want %x", path, body, malformed)
		}
	}

	response, err := http.Post(httpServer.URL+"/ocsp/root-ca", "application/ocsp-request",
		bytes.NewReader([]byte{1, 2, 3}))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if !bytes.Equal(body, unauthorized) {
		t.Errorf("unknown CA: body %x, want %x", body, unauthorized)
	}

	// The documented POST form carries a trailing slash after the endpoint.
	response, err = http.Post(httpServer.URL+"/ocsp/root-ca/", "application/ocsp-request",
		bytes.NewReader([]byte{1, 2, 3}))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if !bytes.Equal(body, unauthorized) {
		t.Errorf("trailing slash: body %x, want %x", body, unauthorized)
	}

	response, err = http.Post(httpServer.URL+"/ocsp/root-ca", "application/ocsp-request", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if !bytes.Equal(body, malformed) {
		t.Errorf("empty body: body %x, want %x", body, malformed)
	}
}

func TestChunkedPost(t *testing.T) {
	server, _ := newTestServer(t)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	request, err := http.NewRequest(http.MethodPost, httpServer.URL+"/ocsp/root-ca",
		io.NopCloser(strings.NewReader("abc")))
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = -1
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotImplemented {
		t.Errorf("chunked status = %d", response.StatusCode)
	}
}

func TestPostTooLarge(t *testing.T) {
	server, _ := newTestServer(t)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	response, err := http.Post(httpServer.URL+"/ocsp/root-ca", "application/ocsp-request",
		bytes.NewReader(make([]byte, maxReceivedPayloadSize+1)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized status = %d", response.StatusCode)
	}
}

func TestMissingContentLength(t *testing.T) {
	server, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodPost, "/ocsp/root-ca", nil)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusLengthRequired {
		t.Errorf("missing content-length status = %d", recorder.Code)
	}
}

func TestOCSPEndpointLength(t *testing.T) {
	server, _ := newTestServer(t)
	malformed := []byte{0x30, 0x03, 0x0a, 0x01, 0x01}
	path := "/ocsp/" + strings.Repeat("a", ca.MaxEndpointLength)

	// Both GET and POST bound the endpoint.  The POST form buffers it, and
	// the GET form otherwise has no body size limit.
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var body io.Reader
		if method == http.MethodPost {
			body = bytes.NewReader([]byte{1, 2, 3})
		}
		request := httptest.NewRequest(method, path, body)
		if method == http.MethodPost {
			request.Header.Set("Content-Length", "3")
		}
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Errorf("%s long endpoint status = %d", method, recorder.Code)
		}
		if recorder.Header().Get("Content-Type") != "application/ocsp-response" {
			t.Errorf("%s long endpoint content type = %q", method, recorder.Header().Get("Content-Type"))
		}
		if !bytes.Equal(recorder.Body.Bytes(), malformed) {
			t.Errorf("%s long endpoint body = %x, want %x", method, recorder.Body.Bytes(), malformed)
		}
	}
}

// A responder that did not answer within the request deadline reports
// tryLater in a normal OCSP response, which clients treat as retryable,
// rather than an HTTP-level error.
func TestOCSPTimeoutSendsTryLater(t *testing.T) {
	server, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodPost, "/ocsp/root-ca",
		bytes.NewReader([]byte{0x30, 0x00}))
	request.Header.Set("Content-Length", "2")
	ctx, cancel := context.WithCancel(request.Context())
	cancel()
	request = request.WithContext(ctx)
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("timeout status = %d", recorder.Code)
	}
	want := []byte{0x30, 0x03, 0x0a, 0x01, 0x03}
	if !bytes.Equal(recorder.Body.Bytes(), want) {
		t.Errorf("timeout body = %x, want %x", recorder.Body.Bytes(), want)
	}
}

func TestSanitizeEndpoint(t *testing.T) {
	if got := sanitizeEndpoint("ok\x1b[31m"); got != "ok?[31m" {
		t.Errorf("sanitize control = %q", got)
	}
	long := strings.Repeat("x", 200)
	got := sanitizeEndpoint(long)
	if len(got) != 131 || !strings.HasSuffix(got, "...") {
		t.Errorf("sanitize long endpoint = %q (len %d)", got, len(got))
	}
}

func TestDrainHandlers(t *testing.T) {
	server := &Server{}
	if !server.beginRequest() {
		t.Fatal("request rejected before drain")
	}
	done := make(chan struct{})
	go func() {
		server.drainHandlers(time.Second)
		close(done)
	}()

	deadline := time.Now().Add(time.Second)
	for {
		server.handlerMu.Lock()
		draining := server.draining
		server.handlerMu.Unlock()
		if draining {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("drain did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if server.beginRequest() {
		t.Fatal("request admitted while draining")
	}
	select {
	case <-done:
		t.Fatal("drain returned while a request was in flight")
	default:
	}
	server.handlers.Done()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("drain did not finish after the last request")
	}
}

func TestDrainHandlersTimeout(t *testing.T) {
	server := &Server{}
	server.handlers.Add(1)
	if server.drainHandlers(10 * time.Millisecond) {
		t.Fatal("drain did not time out with a request in flight")
	}
	server.handlers.Done()
}

func TestRateLimit(t *testing.T) {
	server, _ := newTestServer(t)
	server.limiter = newRateLimiter(1, 2, nil)

	do := func() int {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = "192.0.2.10:1234"
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder.Code
	}
	if code := do(); code != http.StatusBadRequest {
		t.Fatalf("first status = %d", code)
	}
	if code := do(); code != http.StatusBadRequest {
		t.Fatalf("second status = %d", code)
	}
	if code := do(); code != http.StatusServiceUnavailable {
		t.Fatalf("third status = %d, want 503", code)
	}
}

func TestClientAddressTrustedProxy(t *testing.T) {
	prefixes, err := trustedProxyPrefixes([]string{"127.0.0.1", "10.0.0.0/8", "::1", "fe80::/10"})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{trustedProxies: prefixes}
	cases := []struct {
		name      string
		remote    string
		forwarded string
		want      string
	}{
		{"untrusted peer ignores the header", "192.0.2.10:1234", "203.0.113.9", "192.0.2.10"},
		{"trusted peer uses the header", "127.0.0.1:1234", "203.0.113.9", "203.0.113.9"},
		{"rightmost untrusted hop wins", "127.0.0.1:1234", "198.51.100.7, 203.0.113.9, 10.1.2.3", "203.0.113.9"},
		{"all hops trusted uses the leftmost", "127.0.0.1:1234", "10.1.2.3, 10.4.5.6", "10.1.2.3"},
		{"malformed header falls back", "127.0.0.1:1234", "not-an-ip", "127.0.0.1"},
		{"header with a port", "127.0.0.1:1234", "203.0.113.9:5555", "203.0.113.9"},
		{"IPv6 trusted peer", "[::1]:1234", "2001:db8::1", "2001:db8::1"},
		{"scoped IPv6 trusted peer", "[fe80::1%eth0]:1234", "203.0.113.9", "203.0.113.9"},
		{"missing header", "127.0.0.1:1234", "", "127.0.0.1"},
	}
	for _, test := range cases {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = test.remote
		if test.forwarded != "" {
			request.Header.Set("X-Forwarded-For", test.forwarded)
		}
		if got := server.clientAddress(request); got != test.want {
			t.Errorf("%s: clientAddress = %q, want %q", test.name, got, test.want)
		}
	}

	emptyRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	emptyRequest.RemoteAddr = ""
	if got := server.clientAddress(emptyRequest); got != "unknown" {
		t.Errorf("empty RemoteAddr = %q", got)
	}
}

func TestTrustedProxyParsing(t *testing.T) {
	prefixes, err := trustedProxyPrefixes([]string{"127.0.0.1", "10.0.0.0/8", "::1", "::ffff:192.0.2.0/120"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prefixes) != 4 {
		t.Fatalf("prefixes = %v", prefixes)
	}
	if !prefixes[0].Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("single address = %v", prefixes[0])
	}
	if !prefixes[3].Contains(netip.MustParseAddr("192.0.2.5")) {
		t.Errorf("mapped IPv4 prefix = %v", prefixes[3])
	}
	for _, entry := range []string{"not-an-ip", "10.0.0.0/33", "::ffff:0:0/90", "fe80::1%eth0"} {
		if _, err := trustedProxyPrefixes([]string{entry}); err == nil {
			t.Errorf("%q accepted", entry)
		}
	}
}

func TestNewTrustedProxyConfiguration(t *testing.T) {
	cfg := &config.Config{HTTP: config.HTTPConfig{
		Address:        "127.0.0.1",
		Port:           1,
		TrustedProxies: []string{"10.0.0.0/8"},
	}}
	server, err := New(&core.Core{}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(server.trustedProxies) != 1 {
		t.Errorf("trusted proxies = %v", server.trustedProxies)
	}

	cfg.HTTP.TrustedProxies = []string{"bogus"}
	if _, err := New(&core.Core{}, cfg, nil); err == nil {
		t.Error("invalid trusted proxy accepted")
	}
}

func writeTestTLSFiles(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certPath := filepath.Join(directory, "server.crt")
	keyPath := filepath.Join(directory, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestNewTLSConfiguration(t *testing.T) {
	certPath, keyPath := writeTestTLSFiles(t)
	cfg := &config.Config{HTTP: config.HTTPConfig{
		Address:     "127.0.0.1",
		Port:        1,
		TLSCertFile: certPath,
		TLSKeyFile:  keyPath,
	}}
	server, err := New(&core.Core{}, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.tlsConfig == nil || server.http.TLSConfig == nil {
		t.Fatal("TLS is not configured")
	}
	if server.http.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS minimum version = %x", server.http.TLSConfig.MinVersion)
	}
	if len(server.http.TLSConfig.Certificates) != 1 {
		t.Errorf("certificates = %d", len(server.http.TLSConfig.Certificates))
	}

	cfg.HTTP.TLSKeyFile = ""
	if _, err := New(&core.Core{}, cfg, nil); err == nil {
		t.Error("TLS certificate without a key accepted")
	}

	cfg.HTTP.TLSKeyFile = keyPath
	cfg.HTTP.TLSCertFile = filepath.Join(t.TempDir(), "missing.crt")
	if _, err := New(&core.Core{}, cfg, nil); err == nil {
		t.Error("missing TLS certificate accepted")
	}
}
