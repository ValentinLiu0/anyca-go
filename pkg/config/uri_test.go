/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package config

import (
	"strings"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/pkcs11uri"
)

func TestResolveProvider(t *testing.T) {
	cfg := &Config{HSMProviders: []HSMProvider{
		{Name: "one", Model: "Model A", Serial: "s1"},
		{Name: "two", Model: "Model B"},
		{Name: "three"},
	}}

	uri := &pkcs11uri.URI{Provider: "two", Model: "Model B"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err != nil || uri.Provider != "two" {
		t.Errorf("explicit provider = %+v, %v", uri, err)
	}
	uri = &pkcs11uri.URI{Provider: "two", Model: "other"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err == nil ||
		!strings.Contains(err.Error(), "does not match HSM provider") {
		t.Errorf("model mismatch error = %v", err)
	}
	uri = &pkcs11uri.URI{Provider: "one", Serial: "other"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err == nil ||
		!strings.Contains(err.Error(), "serial") {
		t.Errorf("serial mismatch error = %v", err)
	}
	uri = &pkcs11uri.URI{Provider: "missing"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err == nil ||
		!strings.Contains(err.Error(), "unknown HSM provider") {
		t.Errorf("unknown provider error = %v", err)
	}

	uri = &pkcs11uri.URI{Model: "Model A", Serial: "s1"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err != nil || uri.Provider != "one" {
		t.Errorf("full match = %+v, %v", uri, err)
	}
	uri = &pkcs11uri.URI{Serial: "s1"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err != nil || uri.Provider != "one" {
		t.Errorf("loose match = %+v, %v", uri, err)
	}
	// A complete match wins over a provider that only loosely matches.
	uri = &pkcs11uri.URI{Model: "Model A"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err != nil || uri.Provider != "one" {
		t.Errorf("full over loose = %+v, %v", uri, err)
	}

	cfg.HSMProviders = append(cfg.HSMProviders, HSMProvider{Name: "four", Model: "Model A"})
	uri = &pkcs11uri.URI{Model: "Model A"}
	if err := cfg.ResolveProvider(uri, "--key-uri"); err == nil ||
		!strings.Contains(err.Error(), "matches 2 hsm_providers entries") {
		t.Errorf("ambiguous error = %v", err)
	}

	strict := &Config{HSMProviders: []HSMProvider{
		{Name: "one", Model: "Model A"},
		{Name: "two", Model: "Model B"},
	}}
	uri = &pkcs11uri.URI{Model: "Model C"}
	if err := strict.ResolveProvider(uri, "--key-uri"); err == nil ||
		!strings.Contains(err.Error(), "matches no hsm_providers entry") {
		t.Errorf("no match error = %v", err)
	}
	var nilConfig *Config
	if err := nilConfig.ResolveProvider(&pkcs11uri.URI{}, "--key-uri"); err == nil {
		t.Error("nil config accepted")
	}
}
