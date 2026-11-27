/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package config

import (
	"errors"
	"fmt"

	"github.com/ValentinLiu0/anyca/pkg/pkcs11uri"
)

// ResolveProvider selects the hsm_providers entry for uri.  When the URI names
// a provider, model and serial are consistency checks.  Otherwise model and
// serial select an entry; a full match wins over a loose one and the match
// must be unique.  option names the CLI option in diagnostics.
func (c *Config) ResolveProvider(uri *pkcs11uri.URI, option string) error {
	if c == nil || uri == nil {
		return errors.New("missing configuration or URI")
	}
	if uri.Provider != "" {
		match := c.FindHSMProvider(uri.Provider)
		if match == nil {
			return fmt.Errorf("%s references unknown HSM provider: %s", option, uri.Provider)
		}
		if uri.Model != "" && match.Model != "" && uri.Model != match.Model {
			return fmt.Errorf("%s model %q does not match HSM provider %q (model %q)",
				option, uri.Model, match.Name, match.Model)
		}
		if uri.Serial != "" && match.Serial != "" && uri.Serial != match.Serial {
			return fmt.Errorf("%s serial %q does not match HSM provider %q (serial %q)",
				option, uri.Serial, match.Name, match.Serial)
		}
		return nil
	}

	var fullMatch, looseMatch *HSMProvider
	fullMatches, looseMatches := 0, 0
	for i := range c.HSMProviders {
		candidate := &c.HSMProviders[i]
		if candidate.Name == "" {
			continue
		}
		if uri.Model != "" && candidate.Model != "" && uri.Model != candidate.Model {
			continue
		}
		if uri.Serial != "" && candidate.Serial != "" && uri.Serial != candidate.Serial {
			continue
		}
		full := (uri.Model == "" || candidate.Model != "") &&
			(uri.Serial == "" || candidate.Serial != "")
		if full {
			fullMatch = candidate
			fullMatches++
		} else {
			looseMatch = candidate
			looseMatches++
		}
	}
	if fullMatches == 0 && looseMatches == 0 {
		model, serial := "<unset>", "<unset>"
		if uri.Model != "" {
			model = uri.Model
		}
		if uri.Serial != "" {
			serial = uri.Serial
		}
		return fmt.Errorf("%s matches no hsm_providers entry (model %q, serial %q)",
			option, model, serial)
	}
	match, matches := fullMatch, fullMatches
	if matches == 0 {
		match, matches = looseMatch, looseMatches
	}
	if matches > 1 {
		return fmt.Errorf("%s matches %d hsm_providers entries; add model/serial to the configuration or use provider",
			option, matches)
	}
	uri.Provider = match.Name
	return nil
}
