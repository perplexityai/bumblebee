//go:build darwin || linux

package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureStderr runs fn with os.Stderr redirected to a pipe and returns
// everything fn wrote to it.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stderr = orig }()
	fn()
	_ = w.Close()
	os.Stderr = orig
	return <-done
}

// diagLevels parses NDJSON diagnostics from stderr and returns their levels.
func diagLevels(t *testing.T, stderr string) []string {
	t.Helper()
	var levels []string
	sc := bufio.NewScanner(strings.NewReader(stderr))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var d struct {
			Level string `json:"level"`
		}
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			t.Fatalf("stderr line is not an NDJSON diagnostic: %q", line)
		}
		levels = append(levels, d.Level)
	}
	return levels
}

// summaryDiagnosticsCount returns scan_summary.diagnostics_count from an
// NDJSON records file.
func summaryDiagnosticsCount(t *testing.T, path string) int {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		var s struct {
			RecordType       string `json:"record_type"`
			DiagnosticsCount int    `json:"diagnostics_count"`
		}
		if json.Unmarshal([]byte(line), &s) == nil && s.RecordType == "scan_summary" {
			return s.DiagnosticsCount
		}
	}
	t.Fatalf("no scan_summary record in %s", path)
	return 0
}

// quietFixture returns a deep-scan root holding one unreadable directory,
// which the walker reports as a debug diagnostic.
func quietFixture(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 directories; debug diagnostic would not fire")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	return root
}

func TestRunScanQuietDropsRoutineDiagnosticsOnly(t *testing.T) {
	root := quietFixture(t)
	t.Setenv("BUMBLEBEE_TEST_UNSET_DEVICE_ID", "")
	run := func(extra ...string) (string, int) {
		out := filepath.Join(t.TempDir(), "scan.ndjson")
		args := append([]string{
			"--profile", "deep",
			"--root", root,
			"--output", "file",
			"--output-file", out,
			// Missing device id env produces a warn diagnostic.
			"--device-id-env", "BUMBLEBEE_TEST_UNSET_DEVICE_ID",
		}, extra...)
		var code int
		stderr := captureStderr(t, func() { code = runScan(args) })
		if code != 0 {
			t.Fatalf("runScan(%v) exit code = %d, want 0; stderr: %s", extra, code, stderr)
		}
		return stderr, summaryDiagnosticsCount(t, out)
	}

	loud, loudCount := run()
	loudLevels := strings.Join(diagLevels(t, loud), ",")
	for _, want := range []string{"debug", "info", "warn"} {
		if !strings.Contains(loudLevels, want) {
			t.Fatalf("default run missing %s diagnostic; levels=%s", want, loudLevels)
		}
	}
	if !strings.Contains(loud, "scan complete:") {
		t.Fatalf("default run missing scan complete line: %s", loud)
	}

	for _, flag := range []string{"--quiet", "-q"} {
		t.Run(flag, func(t *testing.T) {
			quiet, quietCount := run(flag)
			levels := diagLevels(t, quiet)
			if len(levels) != 1 || levels[0] != "warn" {
				t.Fatalf("%s levels = %v, want exactly [warn]; stderr: %s", flag, levels, quiet)
			}
			if quietCount != loudCount {
				t.Fatalf("%s changed scan_summary.diagnostics_count: %d, default %d", flag, quietCount, loudCount)
			}
		})
	}
}

func TestRunScanQuietKeepsScanLockSkip(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "scan.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--profile=deep", "--root=" + t.TempDir(), "--output=file",
		"--output-file=" + lock + ".ndjson", "--scan-lock-dir=" + lock}

	var code int
	loud := captureStderr(t, func() { code = runScan(args) })
	if code != 0 || !strings.Contains(loud, "holds the scan lock") {
		t.Fatalf("default held-lock run: code=%d stderr=%q", code, loud)
	}
	for _, flag := range []string{"--quiet", "-q"} {
		quiet := captureStderr(t, func() { code = runScan(append(args, flag)) })
		if code != 0 || quiet != loud {
			t.Fatalf("%s held-lock run: code=%d stderr=%q, want 0 and %q", flag, code, quiet, loud)
		}
	}
}

func TestRunScanQuietKeepsMaxDurationTimeoutWarning(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 50; i++ {
		if err := os.MkdirAll(filepath.Join(root, "d", strings.Repeat("x", i+1)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "scan.ndjson")
	args := []string{"--profile=deep", "--root=" + root, "--output=file",
		"--output-file=" + out, "--max-duration=1ns", "-q"}

	var code int
	stderr := captureStderr(t, func() { code = runScan(args) })
	if code != 0 {
		t.Fatalf("quiet timed-out run exit code = %d, want 0; stderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "--max-duration") {
		t.Fatalf("quiet timed-out run did not report the timeout; stderr: %q", stderr)
	}
	for _, level := range diagLevels(t, stderr) {
		if level != "warn" {
			t.Fatalf("quiet timed-out run printed a %s diagnostic; stderr: %s", level, stderr)
		}
	}
}
