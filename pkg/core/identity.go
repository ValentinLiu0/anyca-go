/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"errors"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/store"
)

// RegisterCAIdentity records identity's subject public key hash in database
// and returns its store id.  It is shared by Core's CA loading and the CLI's
// administrative commands so both use the same identity rule.
func RegisterCAIdentity(database *store.Store, identity *ca.CA) (int64, error) {
	if database == nil {
		return 0, errors.New("store is not set")
	}
	if identity == nil {
		return 0, errors.New("CA identity is not set")
	}
	hash := identity.SPKIHash()
	return database.RegisterCA(identity.Name, hash[:])
}
