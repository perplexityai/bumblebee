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
	"strings"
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
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	// Keep the guard inode stable so concurrent scans serialize recovery.
	guard, err := os.OpenFile(path+".guard", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	defer guard.Close()
	info, err := guard.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("scan lock guard must be a regular file")
	}
	if err := syscall.Flock(int(guard.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		reclaimed, err := reclaimScanLock(path, info)
		if err != nil || !reclaimed {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	stage, err := os.MkdirTemp(parent, ".bumblebee-lock-")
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
			_ = syscall.Unlink(path)
		}
		_ = os.RemoveAll(stage)
	}, nil
}

func reclaimScanLock(path string, info os.FileInfo) (bool, error) {
	// Legacy directory locks are owned by callers that do not take the guard.
	if info.Mode()&os.ModeSymlink == 0 {
		return false, nil
	}
	target, err := os.Readlink(path)
	if err != nil || filepath.Base(target) != target || !strings.HasPrefix(target, ".bumblebee-lock-") {
		return false, nil
	}
	stage := filepath.Join(filepath.Dir(path), target)
	if dir, err := os.Lstat(stage); err != nil || !dir.IsDir() {
		return false, nil
	}
	pidFile, err := os.OpenFile(filepath.Join(stage, "pid"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, nil
	}
	defer pidFile.Close()
	if pidInfo, err := pidFile.Stat(); err != nil || !pidInfo.Mode().IsRegular() {
		return false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(pidFile, 32))
	if err != nil || len(raw) == 32 {
		return false, nil
	}
	pid, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 32)
	if err != nil || pid <= 0 || !errors.Is(syscall.Kill(int(pid), 0), syscall.ESRCH) {
		return false, nil
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		return false, nil
	}
	if err := syscall.Unlink(path); err != nil {
		return false, err
	}
	return true, os.RemoveAll(stage)
}
