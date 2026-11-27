/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHSMConfig = `hsm_providers:
  - name: "test"
    library: "/nonexistent/libtest.so"
`

const testServerConfig = `http:
  address: "127.0.0.1"
  port: 8080
crl_publish_path: "./crl"
cacerts_publish_path: "./cacerts"
`

// writeServerTestFiles writes files into one temporary directory and returns
// the path of the requested file.
func writeServerTestFiles(t *testing.T, files map[string]string, name string) string {
	t.Helper()
	dir := t.TempDir()
	for file, text := range files {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, name)
}

func TestParseArguments(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		database string
		hsm      string
		server   string
		action   serverAction
	}{
		{"all short", []string{"anyca-server", "-d", "store.db", "-m", "hsm.yaml", "-s", "server.yaml"},
			"store.db", "hsm.yaml", "server.yaml", actionServe},
		{"all long", []string{"anyca-server", "--database", "store.db", "--hsm-config", "hsm.yaml",
			"--server-config", "server.yaml"}, "store.db", "hsm.yaml", "server.yaml", actionServe},
		{"long equals", []string{"anyca-server", "--database=store.db", "--hsm-config=hsm.yaml",
			"--server-config=server.yaml"}, "store.db", "hsm.yaml", "server.yaml", actionServe},
		{"mixed", []string{"anyca-server", "-d", "store.db", "--hsm-config=hsm.yaml",
			"-s", "server.yaml"}, "store.db", "hsm.yaml", "server.yaml", actionServe},
		{"help", []string{"anyca-server", "-h"}, "", "", "", actionHelp},
		{"version", []string{"anyca-server", "--version"}, "", "", "", actionVersion},
	}
	for _, test := range cases {
		var stderr bytes.Buffer
		options, action, ok := parseArguments(test.args, &stderr)
		if !ok {
			t.Errorf("%s: rejected: %s", test.name, stderr.String())
			continue
		}
		if options.databasePath != test.database || options.hsmConfigPath != test.hsm ||
			options.serverConfigPath != test.server || action != test.action {
			t.Errorf("%s: options %+v action %v, want %q %q %q %v", test.name,
				options, action, test.database, test.hsm, test.server, test.action)
		}
	}

	errors := []struct {
		name string
		args []string
		want string
	}{
		{"missing all", []string{"anyca-server"}, "-d/--database is required"},
		{"missing hsm", []string{"anyca-server", "-d", "store.db"}, "-m/--hsm-config is required"},
		{"missing server", []string{"anyca-server", "-d", "store.db", "-m", "hsm.yaml"},
			"-s/--server-config is required"},
		{"database without value", []string{"anyca-server", "-d"}, "needs a value"},
		{"empty database", []string{"anyca-server", "--database="}, "needs a value"},
		{"hsm without value", []string{"anyca-server", "-m"}, "needs a value"},
		{"empty hsm", []string{"anyca-server", "--hsm-config="}, "needs a value"},
		{"server without value", []string{"anyca-server", "-s"}, "needs a value"},
		{"empty server", []string{"anyca-server", "--server-config="}, "needs a value"},
		{"unknown", []string{"anyca-server", "--bogus"}, "unknown argument"},
	}
	for _, test := range errors {
		var stderr bytes.Buffer
		if _, _, ok := parseArguments(test.args, &stderr); ok {
			t.Errorf("%s: accepted", test.name)
			continue
		}
		if !strings.Contains(stderr.String(), test.want) {
			t.Errorf("%s: diagnostic %q does not contain %q", test.name, stderr.String(), test.want)
		}
	}
}

func TestMainReportsStoreOpenFailure(t *testing.T) {
	directory := t.TempDir()
	hsmPath := filepath.Join(directory, "hsm.yaml")
	serverPath := filepath.Join(directory, "server.yaml")
	if err := os.WriteFile(hsmPath, []byte(testHSMConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverPath, []byte(testServerConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(directory, "missing", "store.db")

	var stdout, stderr bytes.Buffer
	status := Main([]string{"anyca-server", "-d", databasePath, "-m", hsmPath,
		"-s", serverPath}, &stdout, &stderr)
	if status != 1 {
		t.Fatalf("Main = %d, want 1", status)
	}
	logged := stderr.String()
	for _, want := range []string{
		"Failed to open the store", databasePath, "open the database file",
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("log %q does not contain %q", logged, want)
		}
	}
	if strings.Contains(logged, "HTTP server listening") {
		t.Errorf("server started after a store failure: %q", logged)
	}
}

func TestLoadConfiguration(t *testing.T) {
	hsmPath := writeServerTestFiles(t, map[string]string{"hsm-providers.yaml": testHSMConfig}, "hsm-providers.yaml")
	serverPath := writeServerTestFiles(t, map[string]string{"server.yaml": testServerConfig}, "server.yaml")

	cfg, err := loadConfiguration("store.db", hsmPath, serverPath)
	if err != nil {
		t.Fatalf("loadConfiguration: %v", err)
	}
	if cfg.Store.Path != "store.db" {
		t.Errorf("store path = %q", cfg.Store.Path)
	}
	if cfg.HTTP.Address != "127.0.0.1" || cfg.HTTP.Port != 8080 {
		t.Errorf("http = %+v", cfg.HTTP)
	}
	if cfg.CRLPublicPath != "./crl" || cfg.CACertsPublishPath != "./cacerts" {
		t.Errorf("publish paths = %q %q", cfg.CRLPublicPath, cfg.CACertsPublishPath)
	}
	if len(cfg.HSMProviders) != 1 || cfg.HSMProviders[0].Name != "test" {
		t.Errorf("providers = %+v", cfg.HSMProviders)
	}

	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := loadConfiguration("store.db", missing, serverPath); err == nil {
		t.Error("missing HSM file accepted")
	}
	if _, err := loadConfiguration("store.db", hsmPath, missing); err == nil {
		t.Error("missing server file accepted")
	}
	if _, err := loadConfiguration("store.db", hsmPath, ""); err == nil ||
		!strings.Contains(err.Error(), "server configuration file is required") {
		t.Errorf("empty server path error = %v", err)
	}

	// The server file must contain the listener.
	noHTTP := writeServerTestFiles(t, map[string]string{"server.yaml": "crl_publish_path: \"./crl\"\n"}, "server.yaml")
	if _, err := loadConfiguration("store.db", hsmPath, noHTTP); err == nil ||
		!strings.Contains(err.Error(), "missing required key 'http'") {
		t.Errorf("missing http error = %v", err)
	}
}
