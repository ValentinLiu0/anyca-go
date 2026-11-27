/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/ValentinLiu0/anyca/pkg/config"
	"github.com/ValentinLiu0/anyca/pkg/core"
	"github.com/ValentinLiu0/anyca/pkg/store"
	"github.com/ValentinLiu0/anyca/pkg/version"
)

type serverAction int

const (
	actionServe serverAction = iota
	actionHelp
	actionVersion
)

// Main is the anyca-server entry point.  It parses arguments, loads the
// configuration, initializes the core, publishes the start-up state and runs
// the HTTP server until SIGINT or SIGTERM.
func Main(args []string, stdout, stderr io.Writer) int {
	options, action, ok := parseArguments(args, stderr)
	if !ok {
		printUsage(stderr)
		return 1
	}
	switch action {
	case actionHelp:
		printUsage(stdout)
		return 0
	case actionVersion:
		fmt.Fprintf(stdout, "anyca-server %s\n", version.String())
		return 0
	}

	// Debug logging would include complete request URLs, which carry OCSP
	// requests in Base64.  Keep it below the default level.
	logger := slog.New(newLogHandler(stderr, slog.LevelInfo))
	logger.Info(fmt.Sprintf("Welcome to AnyCA (version: %s)", version.String()))

	cfg, err := loadConfiguration(options.databasePath, options.hsmConfigPath, options.serverConfigPath)
	if err != nil {
		logger.Error("config_load failed", "database", options.databasePath,
			"hsm_path", options.hsmConfigPath, "server_path", options.serverConfigPath,
			"error", err)
		return 1
	}
	logger.Info(fmt.Sprintf("Loaded HSM configuration %s and server configuration %s."+
		"\n\tDatabase: %s\n\tHTTP Server: %s:%d"+
		"\n\tCount: HSM Provider: %d",
		options.hsmConfigPath, options.serverConfigPath, options.databasePath,
		cfg.HTTP.Address, cfg.HTTP.Port, len(cfg.HSMProviders)))

	runtime, err := core.Open(cfg, core.Options{Logger: logger})
	if err != nil {
		var openErr *store.OpenError
		if errors.As(err, &openErr) {
			logger.Error("Failed to open the store", "path", openErr.Path,
				"step", openErr.Stage, "error", openErr.Err)
		} else {
			logger.Error("Failed to initialize the core", "error", err)
		}
		return 1
	}
	defer func() { _ = runtime.Close() }()
	logger.Info(fmt.Sprintf("Loaded %d CA(s)", runtime.CACount()))

	crls := newCRLService(runtime, logger)
	if err := crls.Start(); err != nil {
		logger.Error("Failed to start CRL generation", "error", err)
		return 1
	}
	defer crls.Stop()

	httpServer, err := New(runtime, cfg, logger)
	if err != nil {
		logger.Error("Failed to create the HTTP server", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := httpServer.ListenAndServe(ctx); err != nil {
		logger.Error("HTTP service loop failed", "error", err)
		return 1
	}
	return 0
}

// loadConfiguration loads the HSM provider file and the server file that
// carries the HTTP section and publish directories.
func loadConfiguration(databasePath, hsmConfigPath, serverConfigPath string) (*config.Config, error) {
	return config.LoadServer(databasePath, hsmConfigPath, serverConfigPath)
}

type serverOptions struct {
	databasePath     string
	hsmConfigPath    string
	serverConfigPath string
}

// parseArguments handles the server options.  Help and version return
// immediately; -d/--database, -m/--hsm-config and -s/--server-config are
// required to serve.  Both "--name value" and "--name=value" are accepted.
func parseArguments(args []string, stderr io.Writer) (serverOptions, serverAction, bool) {
	var options serverOptions
	for index := 1; index < len(args); index++ {
		argument := args[index]
		switch argument {
		case "-h", "--help":
			return options, actionHelp, true
		case "-V", "--version":
			return options, actionVersion, true
		}
		valueOptions := []struct {
			short  string
			long   string
			target *string
		}{
			{"-d", "--database", &options.databasePath},
			{"-m", "--hsm-config", &options.hsmConfigPath},
			{"-s", "--server-config", &options.serverConfigPath},
		}
		handled := false
		for _, option := range valueOptions {
			if argument == option.short || argument == option.long {
				if index+1 >= len(args) || args[index+1] == "" {
					fmt.Fprintf(stderr, "anyca-server: %s needs a value\n", argument)
					return serverOptions{}, actionServe, false
				}
				index++
				*option.target = args[index]
				handled = true
				break
			}
			if inline, matched := strings.CutPrefix(argument, option.long+"="); matched {
				if inline == "" {
					fmt.Fprintf(stderr, "anyca-server: %s needs a value\n", option.long)
					return serverOptions{}, actionServe, false
				}
				*option.target = inline
				handled = true
				break
			}
		}
		if !handled {
			fmt.Fprintf(stderr, "anyca-server: unknown argument: %s\n", argument)
			return serverOptions{}, actionServe, false
		}
	}
	switch {
	case options.databasePath == "":
		fmt.Fprintf(stderr, "anyca-server: -d/--database is required\n")
		return serverOptions{}, actionServe, false
	case options.hsmConfigPath == "":
		fmt.Fprintf(stderr, "anyca-server: -m/--hsm-config is required\n")
		return serverOptions{}, actionServe, false
	case options.serverConfigPath == "":
		fmt.Fprintf(stderr, "anyca-server: -s/--server-config is required\n")
		return serverOptions{}, actionServe, false
	}
	return options, actionServe, true
}

func printUsage(stream io.Writer) {
	fmt.Fprint(stream,
		"Usage: anyca-server -d|--database <path> -m|--hsm-config <path> -s|--server-config <path>\n"+
			"  -d, --database <path>       SQLite database file\n"+
			"  -m, --hsm-config <path>     HSM provider configuration file\n"+
			"  -s, --server-config <path>  server configuration file with the http section\n"+
			"  -h, --help                  show this help\n"+
			"  -V, --version               show the version\n")
}

// logHandler writes C-style "[LEVEL] message key=value" lines.  It keeps the
// server output plain and stable while still accepting the structured
// attributes the core library logs.
type logHandler struct {
	mu     *sync.Mutex
	writer io.Writer
	level  slog.Level
	attrs  []slog.Attr
	group  string
}

func newLogHandler(writer io.Writer, level slog.Level) *logHandler {
	return &logHandler{mu: new(sync.Mutex), writer: writer, level: level}
}

func (h *logHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *logHandler) Handle(_ context.Context, record slog.Record) error {
	label := "[VERBOSE] "
	switch {
	case record.Level >= slog.LevelError:
		label = "[ERROR]   "
	case record.Level >= slog.LevelWarn:
		label = "[WARN]    "
	case record.Level >= slog.LevelInfo:
		label = "[INFO]    "
	case record.Level >= slog.LevelDebug:
		label = "[DEBUG]   "
	}

	var builder strings.Builder
	builder.WriteString(label)
	builder.WriteString(record.Message)
	for _, attr := range h.attrs {
		writeLogAttr(&builder, h.group, attr)
	}
	record.Attrs(func(attr slog.Attr) bool {
		writeLogAttr(&builder, h.group, attr)
		return true
	})
	builder.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.writer, builder.String())
	return err
}

func writeLogAttr(builder *strings.Builder, group string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		next := group
		if attr.Key != "" {
			if next != "" {
				next += "."
			}
			next += attr.Key
		}
		for _, member := range attr.Value.Group() {
			writeLogAttr(builder, next, member)
		}
		return
	}
	key := attr.Key
	if group != "" {
		key = group + "." + key
	}
	builder.WriteByte(' ')
	builder.WriteString(key)
	builder.WriteByte('=')
	builder.WriteString(attr.Value.String())
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &clone
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	clone := *h
	if clone.group != "" {
		clone.group += "."
	}
	clone.group += name
	return &clone
}
