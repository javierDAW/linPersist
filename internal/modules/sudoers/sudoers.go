// Package sudoers implements the linpersist collector for sudo
// persistence on Linux.
//
// Site_class emitted: sudoers (MITRE T1548.003).
// Loci: /etc/sudoers and every regular file under /etc/sudoers.d/.
//
// Granularity is one record per non-comment, non-blank line. Five
// line kinds are recognized (alias, defaults, user spec, #include,
// #includedir). See normalize.go for the canonical-form rules.
package sudoers

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jarmidaw/linpersist/internal/core"
)

// MITRE ATT&CK technique applied to every record this module emits.
const mitreSudoers = "T1548.003"

// Options configures a Module instance.
type Options struct {
	Root        string
	Now         func() time.Time
	MaxFileSize int64
	// Provenance is wired uniformly across modules. sudoers does not
	// populate ExecTarget (rules describe principals, not binaries)
	// so the resolver is effectively unused here, but the field is
	// present for API symmetry.
	Provenance core.Provenance
	// LiveProcessSet, also unused for sudoers (no ExecTarget) but
	// present for API symmetry across modules.
	LiveProcessSet core.LiveProcessSet
}

const DefaultMaxFileSize = 1 << 20

// Module collects sudoers persistence artifacts.
type Module struct {
	opts Options
}

// New constructs a Module with default fallbacks.
func New(opts Options) *Module {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	if opts.Provenance == nil {
		opts.Provenance = core.NoopProvenance{}
	}
	if opts.LiveProcessSet == nil {
		opts.LiveProcessSet = core.NoopLiveProcessSet{}
	}
	return &Module{opts: opts}
}

// Compile-time interface conformance.
var _ core.Module = (*Module)(nil)

// Name returns "sudoers".
func (m *Module) Name() string { return "sudoers" }

// SiteClasses returns the single site_class this module emits.
func (m *Module) SiteClasses() []string {
	return []string{"sudoers"}
}

// include is one file or directory still to be read.
type include struct {
	path string
	dir  bool
}

// walk is the state of one Collect call.
type walk struct {
	queue []include
	seen  map[string]bool
	emit  func(core.Record)
}

// follow queues the target of an include directive found in file from.
// Paths with %h (host name) are left out: the record of the directive itself
// is already emitted.
func (w *walk) follow(from, rawLine string) {
	kw, path, ok := includeDirective(strings.TrimSpace(rawLine))
	if !ok || path == "" || strings.Contains(path, "%") {
		return
	}
	path = strings.ReplaceAll(path, `\ `, " ")
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(from), path)
	}
	w.queue = append(w.queue, include{path: filepath.Clean(path), dir: kw == "includedir"})
}

// Collect walks /etc/sudoers, every file it includes, and /etc/sudoers.d/*.
func (m *Module) Collect(ctx context.Context, emit func(core.Record)) error {
	w := &walk{seen: map[string]bool{}, emit: emit}
	w.queue = []include{{path: "/etc/sudoers"}, {path: "/etc/sudoers.d", dir: true}}
	var errs []error
	// Includes met along the way are appended to the queue, so a policy
	// parked outside /etc/sudoers.d is read as well.
	for len(w.queue) > 0 {
		next := w.queue[0]
		w.queue = w.queue[1:]
		if w.seen[next.path] {
			continue
		}
		w.seen[next.path] = true
		collect := m.collectFile
		if next.dir {
			collect = m.collectDir
		}
		if err := collect(ctx, next.path, w); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Module) resolve(logical string) string {
	if m.opts.Root == "" {
		return logical
	}
	return filepath.Join(m.opts.Root, logical)
}

func (m *Module) collectFile(ctx context.Context, logical string, w *walk) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	real := m.resolve(logical)
	info, err := core.StatLocus(real)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %s: %w", logical, err)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	m.processFile(ctx, logical, real, info, w)
	return nil
}

func (m *Module) collectDir(ctx context.Context, logicalDir string, w *walk) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	realDir := m.resolve(logicalDir)
	entries, err := os.ReadDir(realDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("readdir %s: %w", logicalDir, err)
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := e.Name()
		if core.SkipDirEntry(name) || strings.HasSuffix(name, ".bak") {
			continue
		}
		logical := filepath.Join(logicalDir, name)
		real := filepath.Join(realDir, name)
		info, err := core.StatLocus(real)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		w.seen[logical] = true
		m.processFile(ctx, logical, real, info, w)
	}
	return nil
}

func (m *Module) processFile(ctx context.Context, logical, real string, info os.FileInfo, w *walk) {
	if info.Size() > m.opts.MaxFileSize {
		w.emit(m.envelopeRecord(logical, info, []core.RecordError{
			{Field: "content_sha256", Code: "SIZE_LIMIT"},
		}))
		return
	}
	raw, err := core.ReadFileCapped(real, m.opts.MaxFileSize)
	if err != nil {
		w.emit(m.envelopeRecord(logical, info, []core.RecordError{
			{Field: "content_sha256", Code: errnoCode(err), Msg: err.Error()},
		}))
		return
	}
	if len(raw) == 0 {
		return
	}

	for _, rawLine := range logicalLines(raw) {
		if ctx.Err() != nil {
			return
		}
		pl := parseLine(rawLine)
		if pl.kind == lineEmpty {
			continue
		}
		if pl.kind == lineInclude {
			w.follow(logical, rawLine)
		}
		w.emit(m.recordFromLine(logical, info, pl))
	}
}

// recordFromLine builds the per-line Record.
func (m *Module) recordFromLine(logical string, info os.FileInfo, pl parsedLine) core.Record {
	rec := core.Record{
		Module:            m.Name(),
		SiteClass:         "sudoers",
		MITRE:             []string{mitreSudoers},
		Locus:             logical,
		ContentSHA256:     core.HashHexString(pl.raw),
		ContentNormSHA256: core.HashHexString(pl.canon),
		ContentSnippet:    snippet(pl.canon),
	}
	core.FillFileMeta(&rec, info)

	signals := m.baseSignals(info, logical)
	switch pl.kind {
	case lineInclude:
		signals = append(signals, core.SignalSudoersIncludeDirective)
	case lineAlias, lineDefaults, lineUserSpec:
		if authenticateDisabled(pl) {
			signals = append(signals, core.SignalSudoersAuthenticateDisabled)
		}
		if hasNoPasswd(pl) {
			signals = append(signals, core.SignalSudoersNoPasswd)
			if nopasswdGtfobin(pl) {
				signals = append(signals, core.SignalSudoersNopasswdGtfobin)
			}
		}
		if hasAllCommands(pl) {
			signals = append(signals, core.SignalSudoersAllCommands)
		}
	}
	rec.Signals = core.DedupSignals(signals)
	return rec
}

func (m *Module) envelopeRecord(logical string, info os.FileInfo, errs []core.RecordError) core.Record {
	rec := core.Record{
		Module:    m.Name(),
		SiteClass: "sudoers",
		MITRE:     []string{mitreSudoers},
		Locus:     logical,
		Errors:    errs,
	}
	if info != nil {
		core.FillFileMeta(&rec, info)
		rec.Signals = core.DedupSignals(m.baseSignals(info, logical))
	}
	return rec
}

// baseSignals returns per-file signals independent of line content.
func (m *Module) baseSignals(info os.FileInfo, logical string) []string {
	var out []string
	mt := info.ModTime().UTC()
	now := m.opts.Now()
	delta := now.Sub(mt)
	switch {
	case delta >= 0 && delta < 7*24*time.Hour:
		out = append(out, core.SignalRecentMtime7d)
	case delta >= 7*24*time.Hour && delta < 30*24*time.Hour:
		out = append(out, core.SignalRecentMtime30d)
	}
	if info.Mode().Perm()&0o002 != 0 {
		out = append(out, core.SignalWorldWritable)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid != 0 && isSystemPath(logical) {
			out = append(out, core.SignalNonRootOwner)
		}
	}
	return out
}

func isSystemPath(p string) bool {
	for _, prefix := range []string{"/etc/", "/usr/", "/lib/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func snippet(s string) string {
	const max = 256
	if len(s) <= max {
		return s
	}
	return s[:max]
}
func errnoCode(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "ENOENT"
	}
	if errors.Is(err, fs.ErrPermission) {
		return "EACCES"
	}
	return "IO_ERROR"
}
