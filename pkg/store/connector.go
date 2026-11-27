/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
)

// pragmaConnector wraps a database/sql driver.Connector and applies the
// connection-scoped SQLite PRAGMAs every time database/sql opens a physical
// connection.  Setting them once after opening the pool is not sufficient:
// the pool may replace a connection (for example after a driver-level error),
// and a replacement silently starts with foreign_keys OFF and busy_timeout 0.
type pragmaConnector struct {
	driver.Connector
	pragmas []string
}

// Connect implements driver.Connector.
func (c pragmaConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	execer, ok := conn.(driver.ExecerContext)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("store: SQLite driver does not support context execution")
	}
	for _, pragma := range c.pragmas {
		if _, err := execer.ExecContext(ctx, pragma, nil); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("store: cannot apply %q: %w", pragma, err)
		}
	}
	return conn, nil
}
