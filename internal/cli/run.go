/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"fmt"
	"io"

	"github.com/ValentinLiu0/anyca/pkg/version"
)

// exitUsage asks Main to print the selected command's help on stderr.
const exitUsage = -1

// app holds the state shared by the command implementations.
type app struct {
	stdout             io.Writer
	stderr             io.Writer
	databasePath       string
	hsmConfigPath      string
	profilePath        string
	crlPublishPath     string
	cacertsPublishPath string
	command            string
	subcommand         string
}

// Main runs anyca-cli.  args includes the program name at index zero.
func Main(args []string, stdout, stderr io.Writer) int {
	a := &app{
		stdout: stdout,
		stderr: stderr,
	}
	if len(args) == 0 {
		args = []string{"anyca-cli"}
	}

	index := 1
	for index < len(args) {
		state, handled := a.parseGlobalOption(args, &index)
		if !handled {
			break
		}
		switch state {
		case parseHelp:
			printUsage(stdout)
			return 0
		case parseVersion:
			printVersion(stdout)
			return 0
		case parseError:
			printUsage(stderr)
			return 1
		}
		index++
	}

	if index >= len(args) {
		printUsage(stderr)
		return 1
	}
	commandName := args[index]
	index++
	if findGroup(commandName) == nil {
		a.errorf("unknown command: %s", commandName)
		printUsage(stderr)
		return 1
	}
	if index >= len(args) {
		printGroupUsage(stderr, commandName)
		return 1
	}
	subcommandName := args[index]
	index++
	if subcommandName == "-h" || subcommandName == "--help" {
		printGroupUsage(stdout, commandName)
		return 0
	}
	entry := findCommand(commandName, subcommandName)
	if entry == nil {
		a.errorf("unknown %s subcommand: %s", commandName, subcommandName)
		printGroupUsage(stderr, commandName)
		return 1
	}
	a.command = commandName
	a.subcommand = subcommandName
	status := entry.run(a, args, index)
	if status == exitUsage {
		a.printCurrentUsage(stderr)
		return 1
	}
	return status
}

// finishParse implements the common handling of --help, --version and option
// errors in a command entry point.
func (a *app) finishParse(state parseState) (int, bool) {
	switch state {
	case parseHelp:
		a.printCurrentUsage(a.stdout)
		return 0, true
	case parseVersion:
		printVersion(a.stdout)
		return 0, true
	case parseError:
		return exitUsage, true
	}
	return 0, false
}

func versionString() string {
	return version.String()
}

func (a *app) printf(format string, arguments ...any) {
	fmt.Fprintf(a.stdout, format, arguments...)
}
