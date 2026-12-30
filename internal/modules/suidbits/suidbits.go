// Package suidbits implements the linpersist collector for setuid /
// setgid binary persistence on Linux.
//
// Site_classes emitted (one record per binary):
//
//   - suid.system   regular file with mode & 04000 under /usr/bin,
//     /usr/sbin, /usr/local/bin, /usr/local/sbin, or /opt
//   - sgid.system   same set of roots with mode & 02000 and no suid bit
//   - suid.user     suid bit set under /tmp, /var/tmp, or /home
//   - sgid.user     sgid bit set under the same user roots without suid
//
// A binary with BOTH bits set lands in the suid.* class (suid wins) but
// both signals fire so the analyst sees the full picture in Q5 / Q7.
//
// MITRE T1548.001 (Abuse Elevation Control Mechanism: Setuid and
// Setgid). The textbook attacker pattern is:
//
//	cp /bin/bash /tmp/.x && chown root:root /tmp/.x && chmod u+s /tmp/.x
//
// from a low-priv shell, leaving a persistent root pivot. The module
// reports every suid/sgid binary it finds; the provenance helper marks
// package-managed binaries (passwd, sudo, mount, ...) as
// pkg_status=managed and the implant under /tmp/ surfaces in Q11 with
// the non_package_path + suid_bit_set signal pair.
//
// Performance: the agent walks at most ~10 roots per host with
// Lstat-only (no file content read for stacking), so a default invocation
// touches at most a few thousand files in <100 ms on a representative
// Ubuntu host. The optional content_sha256 read is bounded by
// MaxContentReadBytes (16 MiB) so a runaway giant binary cannot dominate
// the run.
package suidbits

import (
	"context"
	"encoding/binary"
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

// privilegedCapMask is the set of capability bits (in the permitted set,
// caps 0..31) that grant a direct path to root / policy bypass. Used to
// raise SignalFileCapPrivileged. cap numbers per linux/capability.h:
// DAC_OVERRIDE=1, DAC_READ_SEARCH=2, SETGID=6, SETUID=7, SYS_MODULE=16,
// SYS_RAWIO=17, SYS_PTRACE=19, SYS_ADMIN=21, SETFCAP=31.
const privilegedCapMask = 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<6 | 1<<7 | 1<<16 | 1<<17 | 1<<19 | 1<<21 | 1<<31

// readFileCaps reads the security.capability xattr of realPath and
// reports whether file capabilities are present and whether the
// permitted set includes a privileged capability. The xattr is a
// little-endian vfs_cap_data: magic_etc, then permitted[0]/inheritable[0]
// (v1) and permitted[1]/inheritable[1] (v2/v3). We only need permitted[0]
// (caps 0..31) for the privileged check; all privesc caps fall there.
func readFileCaps(realPath string) (present, privileged bool) {
	var buf [64]byte
	n, err := syscall.Getxattr(realPath, "security.capability", buf[:])
	if err != nil || n < 8 {
		return false, false
	}
	permitted0 := binary.LittleEndian.Uint32(buf[4:8])
	return true, permitted0&privilegedCapMask != 0
}

const (
	mitreSetuid = "T1548.001"

	// DefaultMaxContentReadBytes bounds the content_sha256 streaming
	// read. Real suid binaries are well under 1 MiB; 16 MiB is the
	// safety net so a 4 GiB curiosity does not dominate the agent's
	// wall-clock.
	DefaultMaxContentReadBytes int64 = 16 * 1024 * 1024
)

// DefaultRoots is the set of filesystem subtrees walked when
// Options.Roots is nil. The four /usr* roots and /opt are typical
// system-side suid loci; /tmp, /var/tmp and /home cover the
// implant-side patterns documented in MITRE T1548.001 examples
// (cp /bin/bash /tmp/.x; chmod u+s /tmp/.x).
//
// Order is load-bearing for deterministic NDJSON emission across hosts:
// when two roots overlap (rare) the earlier one wins.
var DefaultRoots = []string{
	"/usr/bin",
	"/usr/sbin",
	"/usr/local",
	"/usr/lib",
	"/usr/lib64",
	"/usr/libexec",
	"/bin", "/sbin", "/lib", "/lib64", // separate only without merged /usr
	"/opt",
	"/root",
	"/etc",
	"/srv",
	"/var/www",
	"/var/spool",
	"/var/cache",
	"/dev/shm",
	"/home",
	"/tmp",
	"/var/tmp",
}

// skipDirs is the set of pseudo-filesystem prefixes the walker must
// never descend into. They never contain real persistence and walking
// /proc recursively can hang on circular symlinks.
var skipDirs = map[string]struct{}{
	"/proc": {},
	"/sys":  {},
	"/dev":  {},
	"/run":  {},
}

// systemRootPrefixes determines the suid.system vs suid.user split.
// A locus that does NOT start with any of these prefixes is classified
// as a user-side suid (implant territory) regardless of which root it
// was discovered under.
var systemRootPrefixes = []string{
	"/usr/bin/", "/usr/sbin/",
	"/usr/local/bin/", "/usr/local/sbin/",
	"/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/usr/local/",
	"/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/",
	"/opt/",
}

// Options configures a suidbits Module.
type Options struct {
	// Root is the WSL/test-harness root that prefixes every walk path.
	// Empty means "real filesystem".
	Root string
	// Roots overrides DefaultRoots when non-nil. Useful in tests to
	// scope the walk to a single tempdir.
	Roots []string
	// Now overrides time.Now for the recent_mtime_* signals.
	Now func() time.Time
	// MaxContentReadBytes caps the per-file content_sha256 streaming
	// read. Files larger than this still emit a record (with
	// SIZE_LIMIT in errors) but no content_sha256.
	MaxContentReadBytes int64
	// Provenance annotates exec_target (== locus for suid binaries).
	// Nil defaults to core.NoopProvenance. Strongly recommended to
	// supply a real resolver — without it every suid binary will
	// report pkg_status=Unknown and the module loses its primary
	// signal-to-noise lever.
	Provenance core.Provenance
	// LiveProcessSet checks whether the suid binary is currently
	// running. A suid binary that is BOTH non-package-managed AND has
	// a live process attached is the highest-confidence implant
	// shape the module surfaces.
	LiveProcessSet core.LiveProcessSet
}

// Module collects suid/sgid binary persistence sites.
type Module struct{ opts Options }

// New constructs a suidbits Module with default fallbacks.
func New(opts Options) *Module {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.MaxContentReadBytes <= 0 {
		opts.MaxContentReadBytes = DefaultMaxContentReadBytes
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

// Name returns the module identifier.
func (m *Module) Name() string { return "suidbits" }

// SiteClasses returns the four classes this module emits.
func (m *Module) SiteClasses() []string {
	return []string{"suid.system", "sgid.system", "suid.user", "sgid.user", "filecap"}
}

// Collect walks every configured root and emits one record per
// suid/sgid binary discovered. Per-root errors are joined and
// returned; one unreadable root never aborts the others.
func (m *Module) Collect(ctx context.Context, emit func(core.Record)) error {
	roots := m.opts.Roots
	if roots == nil {
		roots = core.DistinctDirs(m.resolve, DefaultRoots)
	}
	var errs []error
	for _, root := range roots {
		if err := m.walkRoot(ctx, root, emit); err != nil {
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

// walkRoot is the per-root walker. It uses filepath.WalkDir for stable
// ordering and to keep the stat call count bounded (WalkDir hands us
// the DirEntry; we only Lstat regular files that have a non-zero mode
// after the cheap entry filter).
func (m *Module) walkRoot(ctx context.Context, logicalRoot string, emit func(core.Record)) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	realRoot := m.resolve(logicalRoot)
	if _, err := os.Lstat(realRoot); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %s: %w", logicalRoot, err)
	}
	devs := map[uint64]bool{} // device -> descend into it
	if info, err := os.Stat(realRoot); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			devs[uint64(st.Dev)] = true // the root itself was asked for
		}
	}
	return filepath.WalkDir(realRoot, func(realPath string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			// Skip unreadable subdirs instead of aborting the walk:
			// a single EACCES on /home/<other-user> is normal and
			// should not deny the rest of the root.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		logicalPath := m.logicalize(realPath)
		if d.IsDir() {
			if _, skip := skipDirs[logicalPath]; skip {
				return fs.SkipDir
			}
			if info, err := d.Info(); err == nil {
				if st, ok := info.Sys().(*syscall.Stat_t); ok {
					dev := uint64(st.Dev)
					if _, known := devs[dev]; !known {
						devs[dev] = suidMatters(realPath)
					}
					if !devs[dev] {
						return fs.SkipDir
					}
				}
			}
			return nil
		}
		// Only regular files can carry meaningful suid/sgid semantics.
		// Symlinks have their own mode bits but the kernel honors the
		// target's bits, so flagging a symlink would be a false
		// positive. Use Lstat (not Stat) so we never follow.
		info, err := os.Lstat(realPath)
		if err != nil {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		mode := st.Mode & 0o7777
		isSuid := mode&0o4000 != 0
		isSgid := mode&0o2000 != 0
		hasCaps, privCaps := readFileCaps(realPath)
		if !isSuid && !isSgid && !hasCaps {
			return nil
		}
		rec := m.record(logicalPath, realPath, info, isSuid, isSgid)
		if hasCaps {
			caps := []string{core.SignalFileCapabilitySet}
			if privCaps {
				caps = append(caps, core.SignalFileCapPrivileged)
			}
			rec.Signals = core.DedupSignals(append(rec.Signals, caps...))
			// A file carrying caps but no suid/sgid bit is mislabelled by
			// classify() (which only knows the suid/sgid split); give it
			// its own site_class so the panel and queries treat the
			// capability surface distinctly.
			if !isSuid && !isSgid {
				rec.SiteClass = "filecap"
			}
		}
		emit(rec)
		return nil
	})
}

// logicalize converts a real (rooted) path back to the logical path
// callers expect to see in NDJSON. When Options.Root is empty this is
// a no-op.
// remoteFS are the statfs magics of network and host-share filesystems.
// Walking one can take minutes, and its files belong to another machine.
var remoteFS = map[uint32]bool{
	0x6969: true, 0x517b: true, 0xff534d42: true, 0xfe534d42: true, // nfs, smb, cifs, smb2
	0x01021997: true, 0x65735546: true, 0x00c36400: true, 0x5346414f: true, // 9p, fuse, ceph, afs
	0x0187: true, // autofs
}

// suidMatters reports whether a filesystem mounted inside a walked root is
// worth descending into: a local one on which the kernel honors suid.
func suidMatters(dir string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return true
	}
	const stNosuid = 0x2
	return st.Flags&stNosuid == 0 && !remoteFS[uint32(st.Type)]
}

func (m *Module) logicalize(realPath string) string {
	if m.opts.Root == "" {
		return realPath
	}
	if !strings.HasPrefix(realPath, m.opts.Root) {
		return realPath
	}
	rel := strings.TrimPrefix(realPath, m.opts.Root)
	if rel == "" {
		return "/"
	}
	if !strings.HasPrefix(rel, "/") {
		return "/" + rel
	}
	return rel
}

// record builds the core.Record for a single suid/sgid file. The
// content_norm_sha256 stacking key is mode_octal:basename so two hosts
// carrying the same canonical suid binary (e.g. /usr/bin/passwd mode
// 4755) collapse to one Q1/Q4 group, while an attacker dropping
// /tmp/.x mode 4755 produces a unique norm by virtue of the basename.
// content_sha256 is the real file hash via core.HashReader, capped at
// MaxContentReadBytes; this lets Q6 (exec_target_sha256 stacking) cross
// hosts surface a single dropped payload across the fleet.
func (m *Module) record(logical, realPath string, info os.FileInfo, isSuid, isSgid bool) core.Record {
	siteClass := classify(logical, isSuid)
	mode := uint32(info.Mode().Perm())
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		mode = uint32(st.Mode) & 0o7777
	}
	base := filepath.Base(logical)
	canon := fmt.Sprintf("%04o:%s", mode, base)
	rec := core.Record{
		Module:            m.Name(),
		SiteClass:         siteClass,
		MITRE:             []string{mitreSetuid},
		Locus:             logical,
		ContentNormSHA256: core.HashHexString(canon),
		ContentSnippet:    canon,
		ExecTarget:        logical,
	}
	core.FillFileMeta(&rec, info)
	if hash, ok := m.hashFile(realPath, info.Size()); ok {
		rec.ContentSHA256 = hash
		rec.ExecTargetSHA256 = hash
	} else {
		rec.Errors = append(rec.Errors, core.RecordError{
			Field: "content_sha256", Code: "SIZE_LIMIT",
		})
	}
	signals := m.baseSignals(info, logical)
	if isSuid {
		signals = append(signals, core.SignalSuidBitSet)
	}
	if isSgid {
		signals = append(signals, core.SignalSgidBitSet)
	}
	rec.Signals = core.DedupSignals(signals)
	core.AnnotateExecTargetProvenance(&rec, m.opts.Provenance, rec.ExecTarget)
	core.AnnotateLiveProcess(&rec, m.opts.LiveProcessSet, rec.ExecTarget)
	return rec
}

// classify picks the site_class. The system/user split is by logical
// path prefix, not by which root was being walked when the file was
// found, so a /home/eve binary discovered via a recursive walk of /
// (uncommon but possible in tests) still lands in suid.user.
func classify(logical string, isSuid bool) string {
	system := false
	for _, p := range systemRootPrefixes {
		if strings.HasPrefix(logical, p) {
			system = true
			break
		}
	}
	switch {
	case isSuid && system:
		return "suid.system"
	case isSuid && !system:
		return "suid.user"
	case system:
		return "sgid.system"
	default:
		return "sgid.user"
	}
}

// hashFile streams the file's sha256 if it is under the configured
// size cap. Returns ("", false) on any error or when the file exceeds
// MaxContentReadBytes so the caller can emit a SIZE_LIMIT envelope.
func (m *Module) hashFile(realPath string, size int64) (string, bool) {
	if size > m.opts.MaxContentReadBytes {
		return "", false
	}
	// Hardened open: O_NONBLOCK + fstat-regular, atomic against a FIFO
	// swapped into an attacker-influenced tree (/tmp,/home,/opt) between the
	// walk's Lstat and this open — a blocking read there would HANG the agent.
	f, err := core.OpenRegularNoBlock(realPath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h, _, err := core.HashReader(f)
	if err != nil {
		return "", false
	}
	return h, true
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

// isSystemPath returns true when a non-root owner is anomalous. Suid
// binaries under /home/<user>/ legitimately have the owner equal to
// <user>; suid binaries under /usr/bin owned by a non-root uid are
// the high-confidence implant case.
func isSystemPath(p string) bool {
	for _, prefix := range []string{"/usr/", "/opt/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}
