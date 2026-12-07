// Package maven inventories coordinate presence in standard Maven and Gradle
// caches. It lists entries only: no artifact contents or build files are read.
package maven

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/perplexityai/bumblebee/internal/model"
	"github.com/perplexityai/bumblebee/internal/walk"
)

// MaxDepth bounds Maven's variable-depth group path, including artifact/version.
const MaxDepth = 32

var timestamp = regexp.MustCompile(`^[0-9]{8}\.[0-9]{6}-[0-9]+(?:-[A-Za-z0-9_.-]+)?\.`)
var checksum = regexp.MustCompile(`^[0-9a-f]{1,40}$`)

// CacheRoot recognizes only the two standard cache layouts. The returned anchor
// includes the normally excluded manager directory, so user excludes still win.
func CacheRoot(path string) (manager, anchor string) {
	p := filepath.Clean(path)
	if filepath.Base(p) == "repository" && filepath.Base(filepath.Dir(p)) == ".m2" {
		return "maven", filepath.Dir(p)
	}
	if strings.HasSuffix(filepath.ToSlash(p), "/caches/modules-2/files-2.1") {
		return "gradle", filepath.Dir(filepath.Dir(filepath.Dir(p)))
	}
	return "", ""
}

type Scanner struct {
	Emit     func(model.Record)
	Diag     func(level, path, msg string)
	Excludes []string
}

// ScanCache returns the number of regular file entries considered. Empty,
// partial-only and checksum-only version directories are not observations.
func (s *Scanner) ScanCache(ctx context.Context, path string, base model.Record) (int, error) {
	manager, anchor := CacheRoot(path)
	if manager == "" || walk.ExcludedBetween(anchor, path, s.Excludes) {
		return 0, nil
	}
	// Reject symlinks in every component from the cache anchor to its root.
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return 0, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("cache root is not a real directory: %s", p)
		}
		if p == anchor {
			break
		}
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	count := 0
	gradleEvidence := make(map[string]string)
	var visit func(string, []string) error
	visit = func(rel string, parts []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walk.ExcludedBetween(path, filepath.Join(path, rel), s.Excludes) {
			return nil
		}
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		dir, err := root.Open(rel)
		if err != nil {
			return err
		}
		// Batched reads keep cancellation responsive even in very wide directories.
		var dirs []string
		var evidence string
		for {
			if err := ctx.Err(); err != nil {
				dir.Close()
				return err
			}
			entries, readErr := dir.ReadDir(128)
			for _, entry := range entries {
				name := entry.Name()
				if !validSegment(name) {
					continue
				}
				child := filepath.Join(rel, name)
				if walk.ExcludedBetween(path, filepath.Join(path, child), s.Excludes) {
					continue
				}
				info, err := root.Lstat(child)
				if err != nil {
					s.diagnostic(filepath.Join(path, child), err)
					continue
				}
				if info.Mode()&os.ModeSymlink != 0 {
					continue
				}
				if info.IsDir() {
					dirs = append(dirs, name)
					continue
				}
				if !info.Mode().IsRegular() {
					continue
				}
				count++
				if info.Size() == 0 {
					continue
				}
				artifact, version := "", ""
				if manager == "maven" && len(parts) >= 3 && validGroupParts(parts[:len(parts)-2]) {
					artifact, version = parts[len(parts)-2], parts[len(parts)-1]
				} else if manager == "gradle" && len(parts) == 4 && validGroupParts(strings.Split(parts[0], ".")) && checksum.MatchString(parts[3]) {
					artifact, version = parts[1], parts[2]
				}
				if artifact != "" && artifactFile(name, artifact, version) && (evidence == "" || child < evidence) {
					evidence = child
				}
			}
			if readErr != nil {
				if readErr != io.EOF {
					dir.Close()
					return readErr
				}
				break
			}
		}
		if err := dir.Close(); err != nil {
			return err
		}
		if evidence != "" {
			var group, artifact, version string
			var versionRel string
			if manager == "maven" {
				group = strings.Join(parts[:len(parts)-2], ".")
				artifact, version = parts[len(parts)-2], parts[len(parts)-1]
				versionRel = rel
			} else {
				group, artifact, version = parts[0], parts[1], parts[2]
				versionRel = filepath.Dir(rel)
			}
			// Collect Gradle hash observations below into one version observation.
			if manager == "maven" {
				s.emit(base, manager, group, artifact, version, filepath.Join(path, evidence))
				return nil
			}
			gradleEvidence[versionRel] = choose(gradleEvidence[versionRel], evidence)
		}
		limit := MaxDepth
		if manager == "gradle" {
			limit = 4
		}
		if len(parts) >= limit {
			if manager == "maven" && len(dirs) > 0 {
				s.diagnostic(filepath.Join(path, rel), fmt.Errorf("cache directory depth exceeds %d; subtree skipped", MaxDepth))
			}
			return nil
		}
		sort.Strings(dirs)
		for _, name := range dirs {
			if manager == "gradle" && len(parts) == 3 && !checksum.MatchString(name) {
				continue
			}
			if err := visit(filepath.Join(rel, name), append(append([]string(nil), parts...), name)); err != nil {
				if ctx.Err() != nil {
					return err
				}
				s.diagnostic(filepath.Join(path, rel, name), err)
			}
		}
		return nil
	}
	// Only one evidence file is emitted per Gradle coordinate/version, even when
	// POM, JAR, classifier and multiple checksum directories coexist.
	if err := visit(".", nil); err != nil {
		return count, err
	}
	keys := make([]string, 0, len(gradleEvidence))
	for key := range gradleEvidence {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		parts := strings.Split(filepath.ToSlash(key), "/")
		s.emit(base, manager, parts[0], parts[1], parts[2], filepath.Join(path, gradleEvidence[key]))
	}
	return count, nil
}

func choose(a, b string) string {
	if a == "" || b < a {
		return b
	}
	return a
}

func (s *Scanner) emit(base model.Record, manager, group, artifact, version, evidence string) {
	r := base
	r.Ecosystem = model.EcosystemMaven
	r.PackageName = group + ":" + artifact
	r.NormalizedName = r.PackageName
	r.Version = version
	r.ProjectPath = ""
	r.DirectDependency = nil
	r.InstallScope = "cache"
	r.PackageManager = manager
	r.SourceType = "gradle-cache"
	if manager == "maven" {
		r.SourceType = "maven-local-repository"
	}
	r.SourceFile = evidence
	r.Confidence = "high"
	s.Emit(r)
}

func (s *Scanner) diagnostic(path string, err error) {
	if s.Diag != nil {
		s.Diag("warn", path, err.Error())
	}
}

func validGroupParts(parts []string) bool {
	for _, part := range parts {
		if !validSegment(part) || strings.Contains(part, ".") {
			return false
		}
	}
	return len(parts) > 0
}

func validSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, ":/\\") && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0 && !strings.HasPrefix(s, ".")
}

func artifactFile(name, artifact, version string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".lastupdated", ".part", ".tmp", ".sha1", ".sha256", ".sha512", ".md5", ".asc", ".sig"} {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	prefix := artifact + "-" + version
	if strings.HasPrefix(name, prefix+".") {
		return len(name) > len(prefix)+1
	}
	if strings.HasPrefix(name, prefix+"-") {
		rest := strings.TrimPrefix(name, prefix+"-")
		return strings.Contains(rest, ".") && !strings.HasPrefix(rest, ".") && !strings.HasSuffix(rest, ".")
	}
	if base, ok := strings.CutSuffix(version, "-SNAPSHOT"); ok {
		rest, ok := strings.CutPrefix(name, artifact+"-"+base+"-")
		return ok && timestamp.MatchString(rest) && !strings.HasSuffix(rest, ".")
	}
	return false
}
