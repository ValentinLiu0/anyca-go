/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package cli

import (
	"fmt"
	"strings"
)

// parseState is the outcome of parsing command arguments.
type parseState int

const (
	parseOK parseState = iota
	parseHelp
	parseVersion
	parseError
)

// optionSpec describes one command option.  A flag stores true and takes no
// value; other options call set with the option value.
type optionSpec struct {
	name       string
	flag       bool
	allowEmpty bool
	set        func(string) error
}

func stringSpec(name string, target *string) optionSpec {
	return optionSpec{name: name, set: func(value string) error {
		*target = value
		return nil
	}}
}

func stringEmptySpec(name string, target *string) optionSpec {
	return optionSpec{name: name, allowEmpty: true, set: func(value string) error {
		*target = value
		return nil
	}}
}

// optionValue records whether an option was supplied as well as its value,
// matching the C CLI's NULL-versus-set distinction.
type optionValue struct {
	text  string
	given bool
}

func (v *optionValue) set(text string) error {
	v.text = text
	v.given = true
	return nil
}

// or returns the value, or fallback when the option was not supplied.
func (v optionValue) or(fallback string) string {
	if v.given {
		return v.text
	}
	return fallback
}

func valueSpec(name string, target *optionValue) optionSpec {
	return optionSpec{name: name, set: target.set}
}

func boolSpec(name string, target *bool) optionSpec {
	return optionSpec{name: name, flag: true, set: func(string) error {
		*target = true
		return nil
	}}
}

// matchOption matches "--name" or "--name=value".  hasInline distinguishes
// an explicit empty value from an absent one.
func matchOption(argument, name string) (inline string, hasInline, matched bool) {
	if argument == name {
		return "", false, true
	}
	if strings.HasPrefix(argument, name) && len(argument) > len(name) && argument[len(name)] == '=' {
		return argument[len(name)+1:], true, true
	}
	return "", false, false
}

// parseGlobalOption handles the options accepted before or after the command:
// help, version, the database path and the configuration file paths.  The
// caller advances index past a consumed value.
func (a *app) parseGlobalOption(args []string, index *int) (parseState, bool) {
	argument := args[*index]
	switch argument {
	case "-h", "--help":
		return parseHelp, true
	case "-V", "--version":
		return parseVersion, true
	}
	options := []struct {
		short  string
		long   string
		target *string
	}{
		{"-d", "--database", &a.databasePath},
		{"-m", "--hsm-config", &a.hsmConfigPath},
		{"-p", "--profile", &a.profilePath},
		{"", "--crl-publish-path", &a.crlPublishPath},
		{"", "--cacerts-publish-path", &a.cacertsPublishPath},
	}
	for _, option := range options {
		if option.short != "" && argument == option.short {
			if *index+1 >= len(args) || args[*index+1] == "" {
				a.errorf("%s needs a value", argument)
				return parseError, true
			}
			(*index)++
			*option.target = args[*index]
			return parseOK, true
		}
		if inline, hasInline, matched := matchOption(argument, option.long); matched {
			value, ok := a.optionValue(args, index, inline, hasInline, option.long, false)
			if !ok {
				return parseError, true
			}
			*option.target = value
			return parseOK, true
		}
	}
	return parseOK, false
}

// parseOptions parses global options and the command options in specs,
// starting at index first.  It mirrors the C option parser: options may
// appear in any order, long options accept "=value", and an empty value is
// rejected unless the option allows it.
func (a *app) parseOptions(args []string, first int, specs []optionSpec) parseState {
	for index := first; index < len(args); index++ {
		if state, handled := a.parseGlobalOption(args, &index); handled {
			if state != parseOK {
				return state
			}
			continue
		}

		argument := args[index]
		handled := false
		for _, spec := range specs {
			if spec.flag {
				if argument != spec.name {
					continue
				}
				if err := spec.set(""); err != nil {
					a.errorf("%v", err)
					return parseError
				}
				handled = true
				break
			}
			inline, hasInline, matched := matchOption(argument, spec.name)
			if !matched {
				continue
			}
			value, ok := a.optionValue(args, &index, inline, hasInline, spec.name, spec.allowEmpty)
			if !ok {
				return parseError
			}
			if err := spec.set(value); err != nil {
				a.errorf("%v", err)
				return parseError
			}
			handled = true
			break
		}
		if !handled {
			a.errorf("unknown option: %s", argument)
			return parseError
		}
	}
	return parseOK
}

// optionValue returns an option's value, taking the next argument when the
// value was not attached with '='.
func (a *app) optionValue(args []string, index *int, inline string, hasInline bool, name string, allowEmpty bool) (string, bool) {
	value := inline
	if !hasInline {
		if *index+1 >= len(args) {
			a.errorf("%s needs a value", name)
			return "", false
		}
		(*index)++
		value = args[*index]
	}
	if value == "" && !allowEmpty {
		a.errorf("%s needs a value", name)
		return "", false
	}
	return value, true
}

// requireOption reports and returns false when an option value is missing.
func (a *app) requireOption(value, option string) bool {
	if value == "" {
		a.errorf("%s is required", option)
		return false
	}
	return true
}

// runCommand parses command options into T and runs the command.
func runCommand[T any](a *app, args []string, first int,
	specs func(*T) []optionSpec, run func(*T) int) int {
	var options T
	state := a.parseOptions(args, first, specs(&options))
	if status, done := a.finishParse(state); done {
		return status
	}
	return run(&options)
}

// runSimpleCommand parses only the global options and runs the command.
func runSimpleCommand(a *app, args []string, first int, run func() int) int {
	state := a.parseOptions(args, first, nil)
	if status, done := a.finishParse(state); done {
		return status
	}
	return run()
}

func (a *app) errorf(format string, arguments ...any) {
	fmt.Fprintf(a.stderr, "anyca-cli: "+format+"\n", arguments...)
}

func (a *app) warnf(format string, arguments ...any) {
	fmt.Fprintf(a.stderr, "anyca-cli: warning: "+format+"\n", arguments...)
}
