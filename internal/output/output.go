// Package output emits NDJSON inventory records, findings, and diagnostics.
//
// Records and findings go to the configured records writer (stdout by default).
// Diagnostics go to the configured diagnostics writer (stderr by default).
// The emitter deduplicates identical package records within a single run using
// the public package-record identity tuple represented by record_id.
// Findings are not deduplicated separately — they shadow their underlying
// package record, which already collapses duplicates.
package output

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/perplexityai/bumblebee/internal/model"
)

// StatsReporter reports transport-side counters that can be copied into
// scan_summary without exposing transport internals to the scanner.
type StatsReporter interface {
	Stats() SinkStats
}

// SinkStats carries best-effort sink-side delivery counters.
type SinkStats struct {
	HTTPBatchesAttempted int
	HTTPBatchesSucceeded int
	HTTPBatchesFailed    int
	HTTPLastStatus       int
}

type Emitter struct {
	records io.Writer
	diags   io.Writer
	runID   string
	quiet   bool

	mu   sync.Mutex
	enc  *json.Encoder
	denc *json.Encoder
	seen map[string]struct{}

	RecordsEmitted int
	Duplicates     int
	Diagnostics    int
}

func New(records, diags io.Writer, runID string) *Emitter {
	return &Emitter{
		records: records,
		diags:   diags,
		runID:   runID,
		enc:     json.NewEncoder(records),
		denc:    json.NewEncoder(diags),
		seen:    make(map[string]struct{}),
	}
}

// SetQuiet suppresses routine (debug- and info-level) diagnostics on the
// diagnostics writer. Warn, error, and any unrecognized level are still
// emitted. Suppressed diagnostics are still counted in Diagnostics, so
// scan_summary.diagnostics_count is the same with or without quiet mode.
func (e *Emitter) SetQuiet(quiet bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.quiet = quiet
}

// ObservePackage reserves the package record's dedupe slot and returns the
// canonicalized record plus whether it is new for this run.
func (e *Emitter) ObservePackage(r model.Record) (model.Record, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.RecordType == "" {
		r.RecordType = model.RecordTypePackage
	}
	if r.RecordID == "" {
		r.RecordID = r.StableID()
	}
	k := r.DedupKey()
	if _, ok := e.seen[k]; ok {
		e.Duplicates++
		return r, false
	}
	e.seen[k] = struct{}{}
	return r, true
}

// EmitObservedPackage writes a package record that has already been
// canonicalized and reserved via ObservePackage.
func (e *Emitter) EmitObservedPackage(r model.Record) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.RecordsEmitted++
	return e.enc.Encode(r)
}

// Emit writes a record unless an identical one has already been written.
// The returned bool reports whether the record was actually written
// (true) or suppressed as a duplicate (false). The error is non-nil only
// when the encoder itself failed.
func (e *Emitter) Emit(r model.Record) (bool, error) {
	r, ok := e.ObservePackage(r)
	if !ok {
		return false, nil
	}
	return true, e.EmitObservedPackage(r)
}

// EmitFinding writes one finding record to the records sink. Findings
// are not deduped at this layer — they ride on their underlying package
// record, which is already deduped.
func (e *Emitter) EmitFinding(f model.Finding) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if f.RecordType == "" {
		f.RecordType = model.RecordTypeFinding
	}
	if f.RecordID == "" {
		f.RecordID = f.StableID()
	}
	return e.enc.Encode(f)
}

// EmitSummary writes a single scan_summary record to the records sink.
// It is written through the same encoder so it shares ordering and
// transport guarantees with package and finding records.
func (e *Emitter) EmitSummary(s model.ScanSummary) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.RecordType == "" {
		s.RecordType = model.RecordTypeScanSummary
	}
	if s.RecordID == "" {
		s.RecordID = s.StableID()
	}
	return e.enc.Encode(s)
}

func (e *Emitter) Diag(level, path, msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Diagnostics++
	if e.quiet && isRoutineLevel(level) {
		return
	}
	d := model.Diagnostic{
		RecordType: model.RecordTypeDiagnostic,
		RunID:      e.runID,
		Time:       time.Now().UTC().Format(time.RFC3339Nano),
		Level:      level,
		Path:       path,
		Message:    msg,
	}
	d.RecordID = d.StableID()
	_ = e.denc.Encode(d)
}

// Close flushes the records writer if it implements io.Closer. The
// diagnostics writer is intentionally left open; callers manage stderr.
func (e *Emitter) Close() error {
	if c, ok := e.records.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// SinkStats returns transport counters if the records writer exposes them.
func (e *Emitter) SinkStats() SinkStats {
	if s, ok := e.records.(StatsReporter); ok {
		return s.Stats()
	}
	return SinkStats{}
}

// isRoutineLevel reports whether a diagnostic level is routine noise that
// quiet mode drops. Unknown levels are not routine, so a new or misspelled
// level is never hidden by accident.
func isRoutineLevel(level string) bool {
	switch level {
	case "debug", "info":
		return true
	}
	return false
}
