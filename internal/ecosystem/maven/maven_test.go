package maven

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perplexityai/bumblebee/internal/model"
)

func TestArtifactEvidence(t *testing.T) {
	for _, tc := range []struct {
		file, version string
		want          bool
	}{
		{"demo-1.0.jar", "1.0", true}, {"demo-1.0.pom", "1.0", true},
		{"demo-1.0-tests.jar", "1.0", true}, {"demo-1.0-bin.tar.gz", "1.0", true},
		{"demo-1.0-SNAPSHOT.jar", "1.0-SNAPSHOT", true},
		{"demo-1.0-20261208.123456-7.jar", "1.0-SNAPSHOT", true},
		{"demo-1.0-20261208.123456-7-tests.jar", "1.0-SNAPSHOT", true},
		{"demo-1.0-20261208.123456-7.pom", "1.0-SNAPSHOT", true},
		{"demo-1.0-20261208.123456.jar", "1.0-SNAPSHOT", false},
		{"demo-1.0-20261208-7.jar", "1.0-SNAPSHOT", false},
		{"demo-1.0-20261208.123456-7.jar", "2.0-SNAPSHOT", false},
		{"demo-1.0.jar.lastUpdated", "1.0", false}, {"demo-1.0.jar.part", "1.0", false},
		{"demo-1.0.jar.tmp", "1.0", false}, {"demo-1.0.jar.sha1", "1.0", false},
		{"demo-1.0.jar.asc", "1.0", false}, {"maven-metadata-local.xml", "1.0", false},
		{"_remote.repositories", "1.0", false}, {"other-1.0.jar", "1.0", false},
		{"demo-1.0.", "1.0", false}, {"demo-1.0-tests.", "1.0", false},
	} {
		if got := artifactFile(tc.file, "demo", tc.version); got != tc.want {
			t.Errorf("%s/%s=%v, want%v", tc.file, tc.version, got, tc.want)
		}
	}
}

func TestCacheBoundaries(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".m2", "repository")
	write := func(rel string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("present"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("Com/Example/demo/1.0/demo-1.0.jar")
	write("Com/Example/demo/1.0/nested/false/9/false-9.jar") // Stop at a proven version directory.
	write("Com/Example/skip/1/skip-1.jar")
	write("org.example/bad/1/bad-1.jar") // Maven group dots must be path separators.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "escape-1.jar"), []byte("present"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Com", "Example", "escape"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "Com", "Example", "escape", "1")); err != nil {
		t.Fatal(err)
	}
	write("Com/Example/filelink/1/placeholder")
	if err := os.Symlink(filepath.Join(outside, "escape-1.jar"), filepath.Join(root, "Com", "Example", "filelink", "1", "filelink-1.jar")); err != nil {
		t.Fatal(err)
	}
	var records []model.Record
	var diagnostics []string
	s := Scanner{Emit: func(r model.Record) { records = append(records, r) }, Diag: func(_, _, msg string) { diagnostics = append(diagnostics, msg) }, Excludes: []string{"skip"}}
	if _, err := s.ScanCache(context.Background(), root, model.Record{}); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].PackageName != "Com.Example:demo" {
		t.Fatalf("records=%+v", records)
	}
	records = nil
	s.Excludes = []string{".m2"}
	if _, err := s.ScanCache(context.Background(), root, model.Record{}); err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatal("ancestor exclusion ignored")
	}
	s.Excludes = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.ScanCache(ctx, root, model.Record{}); err != context.Canceled {
		t.Fatalf("cancel=%v", err)
	}
	deep := strings.Repeat("g/", MaxDepth+1) + "a/1/a-1.jar"
	write(deep)
	if _, err := s.ScanCache(context.Background(), root, model.Record{}); err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) == 0 || !strings.Contains(strings.Join(diagnostics, " "), "depth") {
		t.Fatal("depth skip missing diagnostic")
	}
	linkedHome := t.TempDir()
	if err := os.Symlink(filepath.Join(home, ".m2"), filepath.Join(linkedHome, ".m2")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScanCache(context.Background(), filepath.Join(linkedHome, ".m2", "repository"), model.Record{}); err == nil {
		t.Fatal("symlink anchor accepted")
	}
}

func TestGradleDoesNotDescendBeyondHash(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".gradle", "caches", "modules-2", "files-2.1")
	for _, rel := range []string{"org.example/demo/1/abc/demo-1.jar", "org.example/demo/1/abc/nested/other-1.jar", "org.example/demo/1/def/demo-1.pom", "org.example/nope/1/abcdef/other-1.jar", "org..invalid/demo/1/abc/demo-1.jar"} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("present"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	var records []model.Record
	s := Scanner{Emit: func(r model.Record) { records = append(records, r) }}
	if _, err := s.ScanCache(context.Background(), root, model.Record{}); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].PackageName != "org.example:demo" || records[0].SourceType != "gradle-cache" {
		t.Fatalf("records=%+v", records)
	}
}

func TestCancellationDuringEnumeration(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".m2", "repository")
	for _, artifact := range []string{"a", "b"} {
		file := filepath.Join(root, "org", "example", artifact, "1", artifact+"-1.jar")
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("present"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	count := 0
	s := Scanner{Emit: func(model.Record) { count++; cancel() }}
	if _, err := s.ScanCache(ctx, root, model.Record{}); err != context.Canceled {
		t.Fatalf("error=%v", err)
	}
	if count != 1 {
		t.Fatalf("emitted after cancellation: %d", count)
	}
}
