/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"errors"
	"fmt"

	"github.com/ValentinLiu0/anyca/pkg/ca"
	"github.com/ValentinLiu0/anyca/pkg/fileutil"
)

// PublishCACertificateFile writes a CA's DER certificate to
// <directory>/<name>.crt with atomic replacement.  The server's publication
// path and the CLI's --cacerts-publish-path option share this layout.
func PublishCACertificateFile(directory, name string, der []byte) error {
	if directory == "" {
		return errors.New("publish directory is not set")
	}
	if len(der) == 0 {
		return errors.New("CA certificate is empty")
	}
	if !ca.NameIsValid(name) {
		return errors.New("CA name is not valid as a file name")
	}
	// Public CA certificates stay world-readable; the group write bit lets
	// root and the service account update them.
	if err := makeDirs(directory, cacertsPublishDirMode); err != nil {
		return fmt.Errorf("cannot create the publish directory: %w", err)
	}
	path := joinPath(directory, name+".crt")
	if err := fileutil.WriteFileAtomic(path, der, 0o644); err != nil {
		return fmt.Errorf("cannot publish the certificate: %w", err)
	}
	return nil
}
