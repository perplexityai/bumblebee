package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func TestHMACKeySources(t *testing.T) {
	const key = "test-key"
	t.Setenv("TEST_HMAC_KEY", key)
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct{ env, file string }{{"TEST_HMAC_KEY", ""}, {"", path}} {
		auth, err := buildHTTPAuth("hmac-sha256", "", source.env, source.file)
		if err != nil || auth.Mode != "hmac-sha256" ||
			string(auth.HMACKey) != key || auth.TimestampHeader != "X-Inventory-Timestamp" {
			t.Fatalf("unexpected HMAC configuration: %v", err)
		}
	}
	if _, err := buildHTTPAuth("hmac-sha256", "", "TEST_HMAC_KEY", path); err == nil {
		t.Fatal("accepted both key sources")
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readHMACKeyFile(link); err == nil {
		t.Fatal("accepted a symlink")
	}
	// Set the exact mode regardless of the test runner's umask.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readHMACKeyFile(path); err == nil {
		t.Fatal("accepted a group- or world-readable key")
	}
}

func TestHMACKeyFileRequiresHMACAuth(t *testing.T) {
	t.Setenv("TEST_BEARER_TOKEN", "test-token")
	keyFile := filepath.Join(t.TempDir(), "unused-key")
	for _, mode := range []string{"", "none", "bearer"} {
		if _, err := buildHTTPAuth(mode, "TEST_BEARER_TOKEN", "", keyFile); err == nil {
			t.Errorf("auth mode %q accepted an HMAC key file", mode)
		}
		if _, err := buildHTTPAuth(mode, "TEST_BEARER_TOKEN", "", ""); err != nil {
			t.Errorf("auth mode %q without a key file stopped working: %v", mode, err)
		}
	}
}

func TestScanLockCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.lock")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if release, err := acquireScanLock(path); err != nil || release != nil {
		t.Fatalf("did not respect an existing lock directory: %v", err)
	}
	out := path + ".ndjson"
	args := []string{"--profile=deep", "--root=" + t.TempDir(), "--output=file", "--output-file=" + out}
	if code := runScan(append(args, "--scan-lock-dir="+path)); code != 0 {
		t.Fatalf("locked scan returned %d", code)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("locked scan touched its output: %v", err)
	}
	if code := runScan(args); code != 0 {
		t.Fatalf("scan without the optional lock returned %d", code)
	}
	if info, err := os.Stat(out); err != nil || info.Size() == 0 {
		t.Fatalf("scan without the optional lock did not emit output: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	release, err := acquireScanLock(path)
	if err != nil || release == nil {
		t.Fatalf("failed to obtain lock: %v", err)
	}
	defer release()
	pid, err := os.ReadFile(filepath.Join(path, "pid"))
	if err != nil || string(pid) != strconv.Itoa(os.Getpid())+"\n" {
		t.Fatalf("PID not available to the lock reader: %v", err)
	}
	if err := os.Mkdir(path, 0o700); !os.IsExist(err) {
		t.Fatalf("another caller could create the lock directory: %v", err)
	}
	if second, err := acquireScanLock(path); err != nil || second != nil {
		t.Fatalf("another scan could acquire the lock: %v", err)
	}
	release()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("lock was not removed: %v", err)
	}
}

func TestScanLockCreatesParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "nested", "scan.lock")
	release, err := acquireScanLock(path)
	if err != nil || release == nil {
		t.Fatalf("failed to acquire lock: %v", err)
	}
	defer release()
	info, err := os.Stat(filepath.Dir(path))
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("lock parent was not created with owner-only permissions: %v", err)
	}
}

func TestScanLockRecoversAfterProcessExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.lock")
	child := exec.Command(os.Args[0], "-test.run=^TestScanLockChild$")
	child.Env = append(os.Environ(), "TEST_SCAN_LOCK_PATH="+path)
	if err := child.Run(); err == nil {
		t.Fatal("lock owner unexpectedly exited successfully")
	}
	target, err := os.Readlink(path)
	if err != nil {
		t.Fatalf("child did not publish a lock: %v", err)
	}
	stage := filepath.Join(filepath.Dir(path), target)
	pid, err := os.ReadFile(filepath.Join(stage, "pid"))
	if err != nil || string(pid) != strconv.Itoa(child.Process.Pid)+"\n" {
		t.Fatalf("child did not record its PID: %v", err)
	}

	type attempt struct {
		release func()
		err     error
	}
	const contenders = 8
	start := make(chan struct{})
	results := make(chan attempt, contenders)
	for range contenders {
		go func() {
			<-start
			release, err := acquireScanLock(path)
			results <- attempt{release, err}
		}()
	}
	close(start)
	winners := 0
	for range contenders {
		result := <-results
		if result.err != nil {
			t.Errorf("lock acquisition failed: %v", result.err)
		}
		if result.release != nil {
			winners++
			defer result.release()
		}
	}
	if winners != 1 {
		t.Fatalf("got %d successful acquisitions, want one", winners)
	}
	if _, err := os.Lstat(stage); !os.IsNotExist(err) {
		t.Fatalf("stale lock directory was not removed: %v", err)
	}
}

func TestScanLockChild(t *testing.T) {
	path := os.Getenv("TEST_SCAN_LOCK_PATH")
	if path == "" {
		return
	}
	release, err := acquireScanLock(path)
	if err != nil || release == nil {
		t.Fatalf("child couldn't acquire lock: %v", err)
	}
	// Exit without running the lock cleanup.
	os.Exit(3)
}
