/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/cert"
	"github.com/ValentinLiu0/anyca/pkg/x509util"
)

func testExtensionApp() (*app, *bytes.Buffer) {
	stderr := &bytes.Buffer{}
	return &app{stdout: &bytes.Buffer{}, stderr: stderr}, stderr
}

func subjectAltNameExtension(t *testing.T, critical bool) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal([]asn1.RawValue{
		{Class: 2, Tag: 2, Bytes: []byte("example.test")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: x509util.OIDSubjectAltName, Critical: critical, Value: value}
}

func TestRequestSubjectAltNameValidation(t *testing.T) {
	app, stderr := testExtensionApp()
	valid := subjectAltNameExtension(t, false)
	request := &cert.Request{Extensions: []pkix.Extension{valid}}
	san, ok := app.requestSubjectAltName(request)
	if !ok || !san.present {
		t.Fatalf("valid SAN rejected: %q", stderr.String())
	}

	stderr.Reset()
	request.Extensions = append(request.Extensions, valid)
	if _, ok := app.requestSubjectAltName(request); ok {
		t.Error("duplicate SAN accepted")
	}
	if !strings.Contains(stderr.String(), "duplicate subjectAltName") {
		t.Errorf("diagnostic = %q", stderr.String())
	}

	stderr.Reset()
	request.Extensions = []pkix.Extension{{
		Id:    x509util.OIDSubjectAltName,
		Value: []byte{0x30, 0x02, 0x89, 0x00},
	}}
	if _, ok := app.requestSubjectAltName(request); ok {
		t.Error("malformed SAN accepted")
	}
	if !strings.Contains(stderr.String(), "invalid subjectAltName") {
		t.Errorf("diagnostic = %q", stderr.String())
	}
}
