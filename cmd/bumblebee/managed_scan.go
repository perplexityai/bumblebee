//go:build darwin || linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func readHMACKeyFile(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open HMAC key file: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect HMAC key file: %w", err)
	}
	if info.Mode() != 0o600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("HMAC key file must be regular, owned by the scan user, and mode 0600")
	}
	const maxKeySize = 4096
	key, err := io.ReadAll(io.LimitReader(f, maxKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("read HMAC key file: %w", err)
	}
	if len(key) == 0 || len(key) > maxKeySize || bytes.ContainsAny(key, "\x00\r\n") {
		return nil, fmt.Errorf("invalid HMAC key file contents")
	}
	return key, nil
}

// Publish the PID atomically at path/pid for directory-based callers.
func acquireScanLock(path string) (func(), error) {
	path = filepath.Clean(path)
	if _, err := os.Lstat(path); err == nil {
		return nil, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(path), ".bumblebee-lock-")
	if err != nil {
		return nil, err
	}
	target := filepath.Base(stage)
	if err = os.WriteFile(filepath.Join(stage, "pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err == nil {
		err = os.Symlink(target, path)
	}
	if err != nil {
		_ = os.RemoveAll(stage)
		if errors.Is(err, os.ErrExist) {
			return nil, nil
		}
		return nil, err
	}
	return func() {
		if current, _ := os.Readlink(path); current == target {
			_ = os.Remove(path)
		}
		_ = os.RemoveAll(stage)
	}, nil
}
