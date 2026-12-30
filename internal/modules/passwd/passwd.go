// Package passwd implements the linpersist collector for local
// account persistence on Linux: /etc/passwd, /etc/shadow,
// /etc/group, /etc/gshadow.
//
// Site_classes emitted:
//
//   - passwd.user    one record per filtered passwd line
//   - passwd.shadow  one record per shadow line matching a filtered user
//   - passwd.group   one record per group line
//   - passwd.gshadow one record per gshadow line
//
// Privacy policy (ADR-0005): password hashes are NEVER emitted, whichever
// of the four files holds them. They are reduced to a status
// enum (set / locked / disabled / empty / unknown).
package passwd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jarmidaw/linpersist/internal/core"
)

const (
	mitrePasswd          = "T1136.001"
	mitreGroupPrivileged = "T1098.007"
)

// privilegedGroupSignals maps Linux group names whose membership grants
// privilege escalation (or read-everything access) to the signal that
// fires when a non-root user appears in their member list. See
// internal/core/signals.go for the full rationale per group.
var privilegedGroupSignals = map[string]string{
	"wheel":  core.SignalGroupWheelMembership,
	"sudo":   core.SignalGroupSudoMembership,
	"docker": core.SignalGroupDockerMembership,
	"adm":    core.SignalGroupAdmMembership,
	"lxd":    core.SignalGroupLxdMembership,
	"root":   core.SignalGroupRootMembership,
	"disk":   core.SignalGroupDiskMembership,
	"shadow": core.SignalGroupShadowMembership,
	// Incus is the LXD fork: same socket, same root-equivalent access.
	"incus":       core.SignalGroupLxdMembership,
	"incus-admin": core.SignalGroupLxdMembership,
}

// nonRootMembers parses a sorted comma-separated group-member list and
// returns true if at least one member is not "root" and not empty.
// /etc/group's 4th field is the supplemental-member CSV; users with
// the group as their PRIMARY group don't appear there: collectPasswd
// records those by gid (see accounts.primary).
func nonRootMembers(members string) bool {
	if members == "" {
		return false
	}
	for _, m := range strings.Split(members, ",") {
		if m == "" || m == "root" {
			continue
		}
		return true
	}
	return false
}

// accounts is what /etc/passwd contributes to reading the other files.
type accounts struct {
	// emitted holds the users that passed the passwd filter; only they get
	// a passwd.shadow record.
	emitted map[string]struct{}
	// primary is the set of gids some non-root user with an interactive
	// shell has as primary group. That is full membership, yet /etc/group
	// does not list it. RHEL's sync/shutdown/halt accounts (gid 0) are left
	// out because their "shell" is not one.
	primary map[string]struct{}
}

var interactiveShells = map[string]bool{
	"": true, "sh": true, "bash": true, "dash": true, "ash": true, "zsh": true,
	"ksh": true, "mksh": true, "fish": true, "csh": true, "tcsh": true, "rbash": true,
}

type Options struct {
	Root        string
	Now         func() time.Time
	MaxFileSize int64
	// Provenance annotates the exec_target shell field (when set on a
	// passwd.user record). Nil defaults to core.NoopProvenance.
	Provenance core.Provenance
	// LiveProcessSet membership check for the live_process_attached
	// signal. A shell of /usr/bin/zsh that is in the live set means
	// some user has an active shell session right now.
	LiveProcessSet core.LiveProcessSet
}

const DefaultMaxFileSize = 1 << 20

type Module struct {
	opts Options
}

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

var _ core.Module = (*Module)(nil)

func (m *Module) Name() string { return "passwd" }

func (m *Module) SiteClasses() []string {
	return []string{
		"passwd.user", "passwd.shadow", "passwd.group",
		"passwd.group.privileged", "passwd.gshadow",
	}
}

// Collect reads the four passwd-family files in order. What /etc/passwd
// says about users is reused: to filter /etc/shadow so we only emit shadow records for users that passed
// the passwd filter.
func (m *Module) Collect(ctx context.Context, emit func(core.Record)) error {
	var errs []error
	acc := accounts{emitted: map[string]struct{}{}, primary: map[string]struct{}{}}
	if err := m.collectPasswd(ctx, "/etc/passwd", acc, emit); err != nil {
		errs = append(errs, err)
	}
	if err := m.collectShadow(ctx, "/etc/shadow", acc, emit); err != nil {
		errs = append(errs, err)
	}
	if err := m.collectGroup(ctx, "/etc/group", acc, emit); err != nil {
		errs = append(errs, err)
	}
	if err := m.collectGshadow(ctx, "/etc/gshadow", emit); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *Module) resolve(logical string) string {
	if m.opts.Root == "" {
		return logical
	}
	return filepath.Join(m.opts.Root, logical)
}

// collectPasswd reads /etc/passwd, filters, and emits passwd.user
// records. Fills acc for use by collectShadow and
// collectGroup.
func (m *Module) collectPasswd(ctx context.Context, logical string, acc accounts, emit func(core.Record)) error {
	raw, info, err := m.readFile(ctx, logical, "passwd.user", emit)
	if err != nil || raw == nil {
		return err
	}
	sc := core.NewLineScanner(raw)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		pu, ok := parsePasswdLine(sc.Text())
		if !ok {
			continue
		}
		if !shouldEmitUser(pu) {
			continue
		}
		acc.emitted[pu.user] = struct{}{}
		if !isUIDZero(pu.uid) && (pu.shell == "" || interactiveShells[path.Base(pu.shell)]) {
			acc.primary[pu.gid] = struct{}{}
		}
		emit(m.recordFromPasswdUser(logical, info, pu))
	}
	return nil
}

func (m *Module) collectShadow(ctx context.Context, logical string, acc accounts, emit func(core.Record)) error {
	raw, info, err := m.readFile(ctx, logical, "passwd.shadow", emit)
	if err != nil || raw == nil {
		return err
	}
	sc := core.NewLineScanner(raw)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		se, ok := parseShadowLine(sc.Text())
		if !ok {
			continue
		}
		if _, want := acc.emitted[se.user]; !want {
			continue
		}
		emit(m.recordFromShadow(logical, info, se))
	}
	return nil
}

func (m *Module) collectGroup(ctx context.Context, logical string, acc accounts, emit func(core.Record)) error {
	raw, info, err := m.readFile(ctx, logical, "passwd.group", emit)
	if err != nil || raw == nil {
		return err
	}
	sc := core.NewLineScanner(raw)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		ge, ok := parseGroupLine(sc.Text())
		if !ok {
			continue
		}
		_, primary := acc.primary[ge.gid]
		emit(m.recordFromGroup(logical, info, ge, primary))
	}
	return nil
}

func (m *Module) collectGshadow(ctx context.Context, logical string, emit func(core.Record)) error {
	raw, info, err := m.readFile(ctx, logical, "passwd.gshadow", emit)
	if err != nil || raw == nil {
		return err
	}
	sc := core.NewLineScanner(raw)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		ge, ok := parseGshadowLine(sc.Text())
		if !ok {
			continue
		}
		emit(m.recordFromGshadow(logical, info, ge))
	}
	return nil
}

// readFile is a small helper that handles the common ENOENT /
// SIZE_LIMIT / EACCES paths shared by all four file readers.
// Returns (raw, info, nil) on a clean read of a regular file, or
// (nil, nil, err) when the caller should skip the locus.
func (m *Module) readFile(ctx context.Context, logical, siteClass string, emit func(core.Record)) ([]byte, os.FileInfo, error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	real := m.resolve(logical)
	info, err := core.StatLocus(real)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("lstat %s: %w", logical, err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, nil
	}
	if info.Size() > m.opts.MaxFileSize {
		emit(m.envelopeRecord(logical, info, siteClass, []core.RecordError{
			{Field: "content_sha256", Code: "SIZE_LIMIT"},
		}))
		return nil, info, nil
	}
	raw, err := core.ReadFileCapped(real, m.opts.MaxFileSize)
	if err != nil {
		emit(m.envelopeRecord(logical, info, siteClass, []core.RecordError{
			{Field: "content_sha256", Code: errnoCode(err), Msg: err.Error()},
		}))
		return nil, info, nil
	}
	if len(raw) == 0 {
		return nil, info, nil
	}
	return raw, info, nil
}

func (m *Module) recordFromPasswdUser(logical string, info os.FileInfo, pu passwdUser) core.Record {
	rec := core.Record{
		Module:            m.Name(),
		SiteClass:         "passwd.user",
		MITRE:             []string{mitrePasswd},
		Locus:             logical,
		ContentSHA256:     core.HashHexString(pu.raw),
		ContentNormSHA256: core.HashHexString(pu.raw),
		ContentSnippet:    snippet(pu.raw),
		ExecTarget:        pu.shell,
	}
	core.FillFileMeta(&rec, info)
	signals := m.baseSignals(info, logical)
	if isUIDZero(pu.uid) && pu.user != "root" {
		signals = append(signals, core.SignalPasswdUIDZero)
	}
	// "eve::0:0:..." in /etc/passwd itself: no shadow entry is consulted.
	if pu.pass == "" {
		signals = append(signals, core.SignalPasswdNoPassword)
	}
	signals = append(signals, m.execTargetSignals(pu.shell)...)
	if m.targetMtimeRecent(pu.shell) {
		signals = append(signals, core.SignalRecentTargetMtime7d)
	}
	rec.Signals = core.DedupSignals(signals)
	core.AnnotateExecTargetProvenance(&rec, m.opts.Provenance, rec.ExecTarget)
	core.AnnotateLiveProcess(&rec, m.opts.LiveProcessSet, rec.ExecTarget)
	return rec
}

func (m *Module) recordFromShadow(logical string, info os.FileInfo, se shadowEntry) core.Record {
	// Per ADR-0005: BOTH content_sha256 and content_norm_sha256 are
	// computed over the canonical (hash-stripped) form. The raw hash
	// never enters any sha256 input.
	rec := core.Record{
		Module:            m.Name(),
		SiteClass:         "passwd.shadow",
		MITRE:             []string{mitrePasswd},
		Locus:             logical,
		ContentSHA256:     core.HashHexString(se.canon),
		ContentNormSHA256: core.HashHexString(se.canon),
		ContentSnippet:    snippet(se.canon),
	}
	core.FillFileMeta(&rec, info)
	signals := m.baseSignals(info, logical)
	if se.status == "empty" {
		signals = append(signals, core.SignalPasswdNoPassword)
	}
	rec.Signals = core.DedupSignals(signals)
	return rec
}

func (m *Module) recordFromGroup(logical string, info os.FileInfo, ge groupEntry, primaryMember bool) core.Record {
	rec := core.Record{
		Module:            m.Name(),
		SiteClass:         "passwd.group",
		MITRE:             []string{mitrePasswd},
		Locus:             logical,
		ContentSHA256:     core.HashHexString(ge.raw),
		ContentNormSHA256: core.HashHexString(ge.canon),
		ContentSnippet:    snippet(ge.canon),
	}
	core.FillFileMeta(&rec, info)
	signals := m.baseSignals(info, logical)

	// T1098.007 reclassification: if the group name is on the
	// privileged list AND at least one non-root user is listed as a
	// supplemental member, the record is reclassified to the
	// passwd.group.privileged site_class so MITRE coverage tracks
	// T1098.007 independently of T1136.001 in the fleet-wide panel.
	// Records for privileged groups with only root (or empty
	// membership) remain under passwd.group — they are baseline
	// system shape, not an escalation pivot.
	if sig, ok := privilegedGroupSignals[ge.name]; ok && (primaryMember || nonRootMembers(ge.members)) {
		rec.SiteClass = "passwd.group.privileged"
		rec.MITRE = []string{mitrePasswd, mitreGroupPrivileged}
		signals = append(signals, sig)
	}
	rec.Signals = core.DedupSignals(signals)
	return rec
}

func (m *Module) recordFromGshadow(logical string, info os.FileInfo, ge gshadowEntry) core.Record {
	// Same ADR-0005 policy as shadow: hash never enters any sha256.
	rec := core.Record{
		Module:            m.Name(),
		SiteClass:         "passwd.gshadow",
		MITRE:             []string{mitrePasswd},
		Locus:             logical,
		ContentSHA256:     core.HashHexString(ge.canon),
		ContentNormSHA256: core.HashHexString(ge.canon),
		ContentSnippet:    snippet(ge.canon),
	}
	core.FillFileMeta(&rec, info)
	rec.Signals = core.DedupSignals(m.baseSignals(info, logical))
	return rec
}

func (m *Module) envelopeRecord(logical string, info os.FileInfo, siteClass string, errs []core.RecordError) core.Record {
	rec := core.Record{
		Module:    m.Name(),
		SiteClass: siteClass,
		MITRE:     []string{mitrePasswd},
		Locus:     logical,
		Errors:    errs,
	}
	if info != nil {
		core.FillFileMeta(&rec, info)
		rec.Signals = core.DedupSignals(m.baseSignals(info, logical))
	}
	return rec
}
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

func (m *Module) execTargetSignals(target string) []string {
	var out []string
	if target == "" || !strings.HasPrefix(target, "/") {
		return out
	}
	for _, prefix := range core.TmpDirs {
		if strings.HasPrefix(target, prefix) {
			out = append(out, core.SignalInterpreterInTmp)
			break
		}
	}
	if _, err := os.Stat(m.resolve(target)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			out = append(out, core.SignalExecTargetOrphan)
		}
	}
	return out
}

func (m *Module) targetMtimeRecent(target string) bool {
	if target == "" || !strings.HasPrefix(target, "/") {
		return false
	}
	info, err := os.Stat(m.resolve(target))
	if err != nil {
		return false
	}
	delta := m.opts.Now().Sub(info.ModTime().UTC())
	return delta >= 0 && delta < 7*24*time.Hour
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
