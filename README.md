# AnyCA (Go)

AnyCA is a CA administration tool and OCSP responder.  Private keys live in a
PKCS #11 HSM; CA configurations, issued-certificate records and revocations
live in SQLite; X.509 certificates are issued from the CLI and OCSP responses
are served over HTTP.

This repository is the Go implementation of the C AnyCA project.  It keeps
the SQLite schema, the command names and output, and the OCSP wire format of
the C implementation.  Configuration comes from explicit files: HSM
providers, certificate profiles and server settings each have their own YAML
file, and the database path is a command-line option.  The executables are
named `anyca-cli` and `anyca-server`.

- Self-signed root CAs with HSM-generated RSA, ECDSA or ML-DSA keys, or
  imported CA certificates and keys.
- Certificate issuance from CSR (`cert issue`) or self-signed generation
  (`cert new-root`), with configurable policies, usages and templates.
- Automatic OCSP signing certificates, recorded alongside the CA.
- Multiple PKCS #11 modules per process, selected with RFC 7512 PKCS #11 URIs
  and the AnyCA `provider=` extension.
- DER CRL and CA-certificate publication, on demand and from the server's
  periodic scheduler.
- OCSP responses under `/ocsp/<endpoint>`, with nonce echo, `nextUpdate`,
  preferred signature algorithms and RFC 6960 authorization rules.
- Live CA reload when the CLI changes the store; no server restart needed.

## Architecture

The design separates the reusable library from the two programs.  Programs own
argument parsing, logging, signals and exit codes; the library owns all CA
state and protocol logic.

```
cmd/anyca-cli        cmd/anyca-server
      |                    |
internal/cli        internal/server     programs: options, output, HTTP,
      \                   /             scheduling, signal handling
       \                 /
            pkg/core                     process-wide runtime state:
             /      \                    store, HSM manager, managed CAs
        pkg/ca   pkg/store                per-CA runtime and persistence
           |         |
   pkg/{cert,crl,ocsp}                   protocol and certificate building
           |
        pkg/x509util                     X.509 names, OIDs, serials,
           |                             extensions and signature schemes
   pkg/{hsm,pkcs11uri,config,fileutil,version}   HSM, URI, config and file adapters
           |
   Go standard library, otpki/pkcs11 (purego), modernc.org/sqlite, yaml.v3
```

Dependency rules:

- `pkg/*` never imports `internal/*` or `cmd/*`; every package under `pkg` is
  reusable in another program.
- `internal/cli` and `internal/server` depend on `pkg/core` and the leaf
  packages, never on each other.
- `pkg/core` is an ordinary value with no global session API: several `Core`
  instances may coexist, and every exported method is safe for concurrent
  use.  `pkg/hsm` manages each PKCS #11 module's initialization and finalization
  process-wide with reference counting, so coexisting `Core` instances share
  one module instance.  CA runtime objects already returned remain valid when a
  refresh replaces the managed list.
- Leaf packages depend only on the standard library or their own narrow
  dependencies; `pkg/x509util` is standard-library only, and for example
  `pkg/ocsp` has no HSM or database dependency and accepts a `crypto.Signer`.
- `pkg/hsm` and `pkg/pkcs11uri` do not depend on the AnyCA configuration
  schema: `pkg/core` maps `hsm_providers` entries to `hsm.Provider`, and
  `pkg/config` owns the URI-to-provider matching.

### Library packages

| Package | Responsibility |
| --- | --- |
| `pkg/version` | Version and revision strings. |
| `pkg/config` | Strict YAML loaders for the HSM provider, certificate profile and server files.  Unknown or duplicate keys, aliases, multiple documents and oversized files are rejected.  Also matches PKCS #11 URIs against the configured providers. |
| `pkg/fileutil` | Atomic file replacement shared by CA/CRL publication and CLI output. |
| `pkg/x509util` | X.509 primitives shared by `cert`, `crl` and `ocsp`: object identifiers, distinguished names, serial numbers, extensions, key usages, signature schemes and signature verification. |
| `pkg/store` | SQLite persistence: CA identities, CA configurations, certificate records, revocations, CRL numbers and `data_version` change detection. |
| `pkg/pkcs11uri` | RFC 7512-style PKCS #11 URI parsing/building and PIN file handling, including the AnyCA `provider=` extension. |
| `pkg/hsm` | PKCS #11 modules and tokens: token login caching per PIN, key generation, lookup, introspection, deletion, PIN change, random bytes, RSA/ECDSA/ML-DSA signing. |
| `pkg/cert` | X.509 certificate construction, PKCS #10 parsing and certificate profiles. |
| `pkg/crl` | X.509 v2 CRL construction and signing. |
| `pkg/ocsp` | RFC 6960 request parsing and response generation, including nonces, response extensions and preferred signature algorithms. |
| `pkg/ca` | The CA runtime object: CA certificate, OCSP signer, issuer hashes, RFC 6960 authorization and name/endpoint validation. |
| `pkg/core` | The library façade: opens the store and HSM manager, loads CA configurations, keeps managed CAs current and publishes CA certificates and CRLs.  Accessors check `data_version` at most once per second; `Refresh` checks immediately. |

### Programs

- `cmd/anyca-cli` — the administrative CLI.  `internal/cli` implements the
  `ca`, `cert`, `crl` and `hsm` command groups, exact option parsing and
  help/error output.
- `cmd/anyca-server` — the network service.  `internal/server` implements the
  HTTP transport, the OCSP responder, per-IP rate limiting, connection
  limiting, the 60-second CRL scheduler and graceful shutdown.

## Directory layout

```
cmd/
  anyca-cli/main.go          thin entry point: cli.Main(os.Args, ...)
  anyca-server/main.go       thin entry point: server.Main(os.Args, ...)
internal/
  cli/                       CLI argument handling and command implementations
  server/                    HTTP server, OCSP responder, CRL scheduler
pkg/
  version/  config/  store/  pkcs11uri/  hsm/
  x509/  cert/  crl/  ocsp/  ca/  core/
go.mod  go.sum
```

Tests live next to the package they exercise (`*_test.go`).

## Build

Go 1.27.4 or newer (see `go.mod`).

```sh
go build ./cmd/anyca-cli
go build ./cmd/anyca-server
go test ./...
go vet ./...
```

The build produces `anyca-cli` and `anyca-server` in the current directory.

The version string is `0.1.0-<short-git-commit>`.  Revision data comes from
the VCS stamp that `go build` embeds when the source is inside a git checkout
(the first seven characters of the commit are used).  A build without a commit
reports `0.1.0-unknown`.  To set the revision explicitly:

```sh
go build -ldflags \
  "-X github.com/ValentinLiu0/anyca/pkg/version.Revision=<hash>" \
  -o bin/ ./cmd/anyca-cli ./cmd/anyca-server
```

Dependencies:

- Go standard library for cryptography (`crypto/x509`, `crypto/rsa`,
  `crypto/ecdsa`, `crypto/mldsa`, `encoding/asn1`, `crypto/sha1`/`sha256`/…).
- `github.com/otpki/pkcs11` (raw PKCS #11 layer) for HSM access.  It uses
  purego when cgo is disabled, so builds need no C toolchain and all targets
  can be cross-compiled with `CGO_ENABLED=0`.
- `modernc.org/sqlite` (pure Go, no cgo) for the store.
- `gopkg.in/yaml.v3` for configuration parsing.
- `golang.org/x/sys` for platform calls.

`pkg/ocsp` is implemented in this repository because the standard library's
OCSP support cannot emit response extensions such as the nonce and the
preferred signature algorithms extension.  Its output is verified to be
byte-identical to the C implementation for the same request and time.

## Configuration

There is no single shared configuration file.  Each program receives explicit
paths:

```
anyca-cli -d store.db -m hsm-providers.yaml -p certificate-profile.yaml ca list
anyca-server -d store.db -m hsm-providers.yaml -s server.yaml
```

- `-d`/`--database <path>` — SQLite database file.  Required by store-backed
  commands (`ca`, most `cert` commands and `crl publish`); `hsm` commands and
  `cert new-root` do not open the store.  The value is a plain filesystem
  path; SQLite DSN forms (`?` parameters, `file:` URIs and `:memory:`) are
  rejected.
- `-m`/`--hsm-config <path>` — HSM provider file.  Required by both programs.
- `-p`/`--profile <path>` — certificate profile file.  Optional; commands
  that select a profile need it.
- `-s`/`--server-config <path>` — server file with the required `http`
  section and optional publish directories.  Required by the server.
- `--crl-publish-path` and `--cacerts-publish-path` — CLI publish
  directories; the server reads the equivalent keys from its own file.
  Directories created by either program are group-writable with the setgid
  bit, so root and the service account can publish into the same tree.
  Existing directories keep their permissions; the Debian package
  normalizes its own `/opt/anyca/{crl,cacerts}` tree at install time.

HSM providers live in the file passed with `-m/--hsm-config`;
[hsm-providers.yaml](hsm-providers.yaml) is the example.  The file contains a
single `hsm_providers` list with at least one entry; every entry has a unique
`name` and a `library`, plus optional `model` and `serial` used to match
PKCS #11 URIs that omit `provider=`.

Certificate profiles live in the file passed with `-p/--profile`;
[certificate-profile.yaml](certificate-profile.yaml) is the example.  Each
profile may contain any combination of the three parts, and only the parts
that are present add extensions:

| Part | Keys | Extension |
| --- | --- | --- |
| `usage` | `basic_usages`, `enhanced_usage_oids` | keyUsage, extendedKeyUsage |
| `policy` | `cps` | certificatePolicies |
| `template` | `aia`, `crl_uris` | authorityInfoAccess, cRLDistributionPoints |

Two profile-level switches, `subject_key_identifier` and
`authority_key_identifier`, control the key identifier extensions.  Both
default to `true`; set one to `false` to omit that extension.
`authorityKeyIdentifier` is only added when the certificate has an issuer
certificate (a self-signed root has none), and `--no-aki`/`--no-ski` still
suppress the extensions on `cert issue`.  A profile that adds
`authorityKeyIdentifier` to a CA certificate or `subjectKeyIdentifier` to an
end-entity certificate prints a warning; set the matching switch to `false`
to omit the extension.

Select a profile with `--certificate-profile` on `ca create`, `cert new-root`
and `cert issue --basic`; `ca create` defaults to the `ca` profile.

The server file passed with `-s/--server-config` holds the listener and the
publish directories:

```yaml
http:
  address: "127.0.0.1"
  port: 8080
crl_publish_path: "./crl"
cacerts_publish_path: "./cacerts"
```

`http` is required; the publish paths are optional and enable scheduled CRL
and CA-certificate publication.  The server also accepts the Go-only
`http.tls_cert_file`, `http.tls_key_file` and `http.trusted_proxies` keys.
[server.example.yaml](server.example.yaml) is the example.

The C `config.yaml` is no longer read.  Move `hsm_providers` into the file
passed with `-m/--hsm-config`, rewrite the usage/policy/template catalogs as
`certificate_profiles` entries in the file passed with `-p/--profile`, move
`http` and the publish paths into the file passed with `-s/--server-config`,
and pass the old `store.path` with `-d/--database`.

Every loader is deliberately strict: the HSM provider, certificate profile
and server files reject unknown or duplicate keys, aliases, multiple
documents and oversized content.  The database path is never read from YAML.

## CLI

`anyca-cli --help` lists the groups; `anyca-cli <group> --help` and
`anyca-cli <group> <subcommand> --help` show subcommands and options.

```
anyca-cli ca    create | import | list | update | delete | publish-crl | ocsp-renew
anyca-cli cert  issue | new-root | record | revoke | list
anyca-cli crl   publish
anyca-cli hsm   list | token-info | key-list | key-info | fetch-uri | search-key |
                keygen | keydel | pin-set
```

Command names and success/error messages follow the C implementation apart
from the hyphenated program name.  The option set differs where the shared
configuration file was replaced by explicit option files (see above).
Private keys are created in and never leave the HSM; the CLI only reads
public keys and certificates.

## Server

`anyca-server -d store.db -m hsm-providers.yaml -s server.yaml` serves:

- `GET /ocsp/<endpoint>/<base64 request>` and `POST /ocsp/<endpoint>/`
  (`application/ocsp-request`) for configured CA endpoints.  The GET form
  carries the standard padded Base64 of the DER request in the path after
  the endpoint; POST carries the DER request in the body.  Responses use
  `application/ocsp-response`.
- `POST /acme/...` → `501 Not Implemented`.
- Unknown paths → `400 Bad Request`; unsupported methods → `405`; chunked
  POST → `501`; missing `Content-Length` → `411`; bodies over 10 KiB → `413`;
  requests with more than 32 SingleRequests → OCSP `malformedRequest`.
- Per-IP token buckets (`requests_per_second`, `request_burst`) with the
  C server's defaults (1000 requests/s, burst 2000) and a 503 response when
  exhausted; a connection cap from `max_connections` (default 1024).
- Native TLS when `http.tls_cert_file` and `http.tls_key_file` are both set
  (TLS 1.2 minimum).  Otherwise terminate TLS in a reverse proxy and keep the
  listener on loopback.
- `http.trusted_proxies` lists the proxy addresses or CIDRs whose
  `X-Forwarded-For` header is honoured.  Entries are parsed right to left, so
  a client cannot evade its bucket by adding header entries itself.  Without
  this option every client behind a proxy shares one bucket.

The explicit database, HSM provider and server files, the certificate
profile file, the CLI publish-path options and the TLS and trusted-proxy
options are Go-only extensions; the C `config.yaml` is no longer read.

At startup the server loads the CA list, publishes CA certificates and CRLs
when the publish paths are configured, and then republishes CRLs as their
periods become due (checked every 60 seconds).  `SIGINT`/`SIGTERM` trigger a
graceful shutdown.

## Differences from the C implementation

- The executables are `anyca-cli` and `anyca-server` instead of `anyca_cli`
  and `anyca_server`.  The version format (`0.1.0-<short-git-commit>`) and the
  `unknown` fallback match the C build.
- The HTTP transport uses `net/http` rather than libwebsockets, with the same
  routes, status codes, payload limits and OCSP error mappings.
- Rate limiting keys on the peer IP address, matching `lws_get_peer_simple`
  in the C server, not on `host:port`.  With `http.trusted_proxies` the
  client address is taken from `X-Forwarded-For` only when the direct peer is
  one of the configured proxies.
- HSM providers live in the file passed with `-m/--hsm-config` instead of the
  shared configuration.
- Certificate profiles combine the C implementation's usage, policy and
  template catalogs into one `certificate_profiles` entry selected with
  `--certificate-profile`; profiles live in the file passed with
  `-p/--profile` instead of the shared configuration.
- The server's `http` section and publish directories live in the file passed
  with `-s/--server-config`; there is no shared configuration file and the
  database path is passed with `-d/--database`.
- The Go library has no global core/session; programs create a `core.Core`.
