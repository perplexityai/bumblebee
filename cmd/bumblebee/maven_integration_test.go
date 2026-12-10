package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise both real commands, including default-root selection, OSV conversion,
// catalog normalization, package emission and finding generation. No live services.
func TestMavenCacheCLI(t *testing.T) {
	home := t.TempDir()
	write := func(rel, text string) string {
		t.Helper()
		p := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.MkdirAll(filepath.Join(home, "code"), 0755); err != nil {
		t.Fatal(err)
	}
	mavenRoot := filepath.Join(home, ".m2", "repository")
	gradleRoot := filepath.Join(home, ".gradle", "caches", "modules-2", "files-2.1")
	// Files are presence markers, deliberately not parsed as JAR contents.
	write(".m2/repository/Org/Example/demo/1.2.3/demo-1.2.3.jar", "artifact")
	write(".m2/repository/Org/Example/demo/1.2.3/demo-1.2.3.pom", "descriptor")
	write(".m2/repository/Org/Example/bom/2.0/bom-2.0.pom", "descriptor")
	write(".m2/repository/Org/Example/snap/3.0-SNAPSHOT/snap-3.0-20261208.123456-7-tests.jar", "artifact")
	write(".gradle/caches/modules-2/files-2.1/Org.Example/demo/1.2.3/abcdef/demo-1.2.3.jar", "artifact")
	write(".gradle/caches/modules-2/files-2.1/Org.Example/demo/1.2.3/123456/demo-1.2.3.pom", "descriptor")
	for rel, text := range map[string]string{
		".m2/repository/Org/Example/failed/1/failed-1.jar.lastUpdated":                      "error",
		".m2/repository/Org/Example/checksum/1/checksum-1.jar.sha1":                         "hash",
		".m2/repository/Org/Example/zero/1/zero-1.jar":                                      "",
		".m2/repository/Org/Example/wrong/1/other-1.jar":                                    "artifact",
		".gradle/caches/modules-2/files-2.1/Org.Example/failed/1/abc/failed-1.jar.part":     "partial",
		".gradle/caches/modules-2/files-2.1/Org.Example/badhash/1/not-a-hash/badhash-1.jar": "artifact",
		".m2/settings.xml": "must not inspect configuration",
	} {
		write(rel, text)
	}
	if err := os.MkdirAll(filepath.Join(mavenRoot, "Org", "Example", "empty", "1"), 0755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "escape-1.jar"), []byte("artifact"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mavenRoot, "Org", "Example", "escape"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(mavenRoot, "Org", "Example", "escape", "1")); err != nil {
		t.Fatal(err)
	}
	// The wrong-case catalog entry must not match case-sensitive Maven coordinates.
	osvPath := write("fixture-osv.json", `{"id":"MAL-2099-1","affected":[{"package":{"ecosystem":"Maven","name":"Org.Example:demo"},"versions":["1.2.3"]},{"package":{"ecosystem":"Maven","name":"org.example:demo"},"versions":["1.2.3"]}]}`)
	bins := t.TempDir()
	build := func(pkg, name string) string {
		t.Helper()
		p := filepath.Join(bins, name)
		c := exec.Command("go", "build", "-o", p, pkg)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
		return p
	}
	cli := build(".", "bumblebee")
	converter := build("../../tools/osvcatalog", "osvcatalog")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	catalog := filepath.Join(bins, "catalog.json")
	if out, err := exec.Command(converter, "-o", catalog, osvPath).CombinedOutput(); err != nil {
		t.Fatalf("convert: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		name               string
		args               []string
		packages, findings int
	}{
		{"baseline", []string{"--profile", "baseline"}, 4, 2},
		{"deep", []string{"--profile", "deep", "--root", home}, 4, 2},
		{"explicit", []string{"--profile", "project", "--root", mavenRoot, "--root", gradleRoot}, 4, 2},
		{"exclude-maven", []string{"--profile", "baseline", "--exclude", ".m2"}, 1, 1},
		{"exclude-gradle", []string{"--profile", "baseline", "--exclude", ".gradle"}, 3, 1},
		{"explicit-exclude", []string{"--profile", "baseline", "--root", mavenRoot, "--exclude", ".m2"}, 0, 0},
		{"project-no-global", []string{"--profile", "project", "--root", filepath.Join(home, "code")}, 0, 0},
		{"no-content-reads", []string{"--profile", "baseline", "--max-file-size", "1"}, 4, 2},
		{"filter", []string{"--profile", "baseline", "--ecosystem", "npm"}, 0, 0},
		{"findings-only", []string{"--profile", "baseline", "--findings-only"}, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"scan", "--exposure-catalog", catalog, "--max-duration", "10s"}, tc.args...)
			if tc.name != "filter" {
				args = append(args, "--ecosystem", "maven")
			}
			cmd := exec.Command(cli, args...)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("scan: %v\n%s", err, out)
			}
			packages, findings := 0, 0
			seen := make(map[string]bool)
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				var r map[string]any
				if err := json.Unmarshal([]byte(line), &r); err != nil {
					t.Fatal(err)
				}
				if r["ecosystem"] != "maven" {
					continue
				}
				switch r["record_type"] {
				case "package":
					packages++
					key := r["package_manager"].(string) + "|" + r["package_name"].(string) + "|" + r["version"].(string)
					allowed := map[string]bool{"maven|Org.Example:demo|1.2.3": true, "gradle|Org.Example:demo|1.2.3": true, "maven|Org.Example:bom|2.0": true, "maven|Org.Example:snap|3.0-SNAPSHOT": true}
					if !allowed[key] || seen[key] {
						t.Fatalf("unexpected or duplicate coordinate: %s", line)
					}
					seen[key] = true
					if r["ecosystem"] != "maven" || r["install_scope"] != "cache" || r["direct_dependency"] != nil || r["project_path"] != nil {
						t.Fatalf("cache semantics: %s", line)
					}
					if r["schema_version"] != "0.3.0" {
						t.Fatalf("new schema: %s", line)
					}
					if r["package_name"] == "Org.Example:snap" && r["version"] != "3.0-SNAPSHOT" {
						t.Fatalf("snapshot version: %s", line)
					}
				case "finding":
					findings++
					if r["package_name"] != "Org.Example:demo" || r["version"] != "1.2.3" {
						t.Fatalf("wrong match: %s", line)
					}
				}
			}
			if packages != tc.packages || findings != tc.findings {
				t.Fatalf("got %d packages/%d findings, want %d/%d\n%s", packages, findings, tc.packages, tc.findings, out)
			}
		})
	}
}
