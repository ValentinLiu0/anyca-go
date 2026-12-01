//go:build unix

/*
 * SPDX-License-Identifier: MIT
 *
 * SPDX-FileCopyrightText: 2026 Valentin Liu (LIU, YUANCHEN) <valentinliu@icloud.com>
 */

package core

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// withUmask runs fn with a umask that strips group write, as the usual 022 or
// 077 setting does, to prove that makeDirs and lockFile set the shared mode
// explicitly.
func withUmask(t *testing.T, mask int, fn func()) {
	t.Helper()
	previous := syscall.Umask(mask)
	defer syscall.Umask(previous)
	fn()
}

func TestMakeDirsEnforcesSharedMode(t *testing.T) {
	withUmask(t, 0o077, func() {
		base := filepath.Join(t.TempDir(), "crl")
		directory := filepath.Join(base, "root")
		if err := makeDirs(directory, crlPublishDirMode); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{base, directory} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o770 {
				t.Errorf("%s mode = %o, want 770", path, info.Mode().Perm())
			}
			if info.Mode()&os.ModeSetgid == 0 {
				t.Errorf("%s does not have the setgid bit", path)
			}
		}
	})
}

func TestLockFileIsGroupWritable(t *testing.T) {
	withUmask(t, 0o077, func() {
		path := filepath.Join(t.TempDir(), ".crl.lock")
		lock, err := lockFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lock.release()

		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o660 {
			t.Errorf("lock mode = %o, want 660", info.Mode().Perm())
		}
	})
}

func TestPublishCACertificateDirectoryMode(t *testing.T) {
	withUmask(t, 0o077, func() {
		directory := filepath.Join(t.TempDir(), "cacerts")
		if err := PublishCACertificateFile(directory, "root", []byte{0x30, 0x00}); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o775 {
			t.Errorf("cacerts mode = %o, want 775", info.Mode().Perm())
		}
	})
}

func TestLockFileRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte("target"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, ".crl.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := lockFile(link); err == nil {
		t.Fatal("lockFile followed a symlink")
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("target mode = %o, want unchanged 600", info.Mode().Perm())
	}
}
