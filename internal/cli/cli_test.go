/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/ValentinLiu0/anyca/pkg/version"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Main(append([]string{"anyca-cli"}, args...), &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func TestGlobalHelpAndVersion(t *testing.T) {
	status, stdout, stderr := runCLI("--help")
	if status != 0 || stderr != "" {
		t.Fatalf("--help = %d, stderr %q", status, stderr)
	}
	for _, want := range []string{"Usage:", "Commands:", "ca", "cert", "crl", "hsm", "Global options:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help does not contain %q", want)
		}
	}

	status, stdout, stderr = runCLI("-V")
	wantVersion := "anyca-cli " + version.String() + "\n"
	if status != 0 || stderr != "" || stdout != wantVersion {
		t.Errorf("-V = %d, %q, %q (want %q)", status, stdout, stderr, wantVersion)
	}
}

func TestArgumentErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no command", nil, "Usage:"},
		{"unknown command", []string{"bogus"}, "anyca-cli: unknown command: bogus"},
		{"missing subcommand", []string{"ca"}, "anyca-cli [global options] ca <subcommand>"},
		{"unknown subcommand", []string{"ca", "bogus"}, "anyca-cli: unknown ca subcommand: bogus"},
		{"config without value", []string{"-d"}, "anyca-cli: -d needs a value"},
		{"unknown option", []string{"ca", "create", "--bogus"}, "anyca-cli: unknown option: --bogus"},
	}
	for _, test := range cases {
		status, _, stderr := runCLI(test.args...)
		if status != 1 {
			t.Errorf("%s: status = %d", test.name, status)
		}
		if !strings.Contains(stderr, test.want) {
			t.Errorf("%s: stderr %q does not contain %q", test.name, stderr, test.want)
		}
	}
}

func TestGroupAndCommandHelp(t *testing.T) {
	status, stdout, stderr := runCLI("ca", "--help")
	if status != 0 || stderr != "" {
		t.Fatalf("ca --help = %d, stderr %q", status, stderr)
	}
	if !strings.Contains(stdout, "Subcommands:") || !strings.Contains(stdout, "create") {
		t.Errorf("group help = %q", stdout)
	}

	status, stdout, stderr = runCLI("ca", "create", "--help")
	if status != 0 || stderr != "" {
		t.Fatalf("ca create --help = %d, stderr %q", status, stderr)
	}
	for _, want := range []string{"Usage: anyca-cli [global options] ca create", "--key-uri", "--ocsp-responder-endpoint"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("command help does not contain %q", want)
		}
	}
}

func TestCommandReportingWithoutHSMConfig(t *testing.T) {
	// A read-only command still reports a missing HSM configuration instead
	// of panicking or exiting successfully.
	dir := t.TempDir()
	status, _, stderr := runCLI("-d", dir+"/store.db", "-m", dir+"/missing.yaml", "ca", "list")
	if status != 1 {
		t.Fatalf("ca list status = %d", status)
	}
	if !strings.Contains(stderr, "anyca-cli:") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestCommandRequiresDatabase(t *testing.T) {
	dir := t.TempDir()
	hsmPath := dir + "/hsm.yaml"
	if err := os.WriteFile(hsmPath, []byte("hsm_providers:\n  - name: p\n    library: l\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, _, stderr := runCLI("-m", hsmPath, "ca", "list")
	if status != 1 {
		t.Fatalf("ca list status = %d", status)
	}
	if !strings.Contains(stderr, "-d/--database is required") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestGlobalOptionPaths(t *testing.T) {
	a := &app{stdout: os.Stdout, stderr: os.Stderr}
	args := []string{"-d", "store.db", "--hsm-config=hsm.yaml", "-p", "profiles.yaml",
		"--crl-publish-path", "./crl", "--cacerts-publish-path=./cacerts"}
	for index := 0; index < len(args); index++ {
		state, handled := a.parseGlobalOption(args, &index)
		if !handled || state != parseOK {
			t.Fatalf("argument %q: handled=%v state=%v", args[index], handled, state)
		}
	}
	if a.databasePath != "store.db" || a.hsmConfigPath != "hsm.yaml" ||
		a.profilePath != "profiles.yaml" || a.crlPublishPath != "./crl" ||
		a.cacertsPublishPath != "./cacerts" {
		t.Errorf("paths = %q %q %q %q %q", a.databasePath, a.hsmConfigPath,
			a.profilePath, a.crlPublishPath, a.cacertsPublishPath)
	}
}

func TestCertificateProfileOptionValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "basic without profile",
			args: []string{"cert", "issue", "--basic", "--in", "request.der",
				"--out", "certificate.der", "--is-ca", "false"},
			want: "--certificate-profile is required with --basic",
		},
		{
			name: "new-root without profile",
			args: []string{"cert", "new-root", "--subject", "CN=root",
				"--key-uri", "pkcs11:token=t;object=k", "--out", "root.der"},
			want: "--certificate-profile is required",
		},
	}
	for _, test := range cases {
		status, _, stderr := runCLI(test.args...)
		if status != 1 {
			t.Errorf("%s: status = %d", test.name, status)
		}
		if !strings.Contains(stderr, test.want) {
			t.Errorf("%s: stderr %q does not contain %q", test.name, stderr, test.want)
		}
	}
}
