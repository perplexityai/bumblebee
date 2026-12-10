package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/perplexityai/bumblebee/internal/exposure"
	"github.com/perplexityai/bumblebee/internal/model"
	"github.com/perplexityai/bumblebee/internal/output"
)

type mavenFailingWriter struct {
	calls int
	err   error
}

func (w *mavenFailingWriter) Write([]byte) (int, error) { w.calls++; return 0, w.err }

func TestMavenCacheStopsOnSinkFailure(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".m2", "repository")
	for i := range 20 {
		version := fmt.Sprintf("%02d", i)
		writeFile(t, filepath.Join(root, "org", "example", "demo", version, "demo-"+version+".jar"), "artifact")
	}
	catalog, err := exposure.Parse([]byte(`{"schema_version":"0.3.0","entries":[{"id":"offline","ecosystem":"maven","package":"org.example:demo","versions":["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, findingsOnly := range []bool{false, true} {
		t.Run(fmt.Sprint("findings-only=", findingsOnly), func(t *testing.T) {
			sinkErr := errors.New("synthetic sink failure")
			sink := &mavenFailingWriter{err: sinkErr}
			res, err := Run(context.Background(), Config{
				Profile: model.ProfileBaseline, Roots: []Root{{Path: root, Kind: model.RootKindUserPackage}},
				Concurrency: 1, Catalog: catalog, FindingsOnly: findingsOnly,
				Emitter: output.New(sink, io.Discard, "sink-test"),
			})
			if !errors.Is(err, sinkErr) {
				t.Fatalf("lost sink error: %v", err)
			}
			if sink.calls != 1 || res.FilesConsidered != 1 {
				t.Fatalf("continued cache after sink failure: writes=%d files=%d", sink.calls, res.FilesConsidered)
			}
			if res.Diagnostics != 0 {
				t.Fatalf("sink cancellation emitted misleading diagnostics: %d", res.Diagnostics)
			}
			if res.TimedOut {
				t.Fatal("sink failure mislabeled as timeout")
			}
		})
	}
}

func TestMavenCachePreservesParentDeadline(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".m2", "repository")
	writeFile(t, filepath.Join(root, "org", "example", "demo", "1", "demo-1.jar"), "artifact")
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	res, err := Run(ctx, Config{Profile: model.ProfileBaseline, Roots: []Root{{Path: root, Kind: model.RootKindUserPackage}}, Emitter: output.New(io.Discard, io.Discard, "deadline-test")})
	if err != nil || !res.TimedOut || res.FilesConsidered != 0 || res.Diagnostics != 0 {
		t.Fatalf("deadline semantics changed: result=%+v error=%v", res, err)
	}
}
