package core

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// PayloadExecSignals derives the exec-target persistence signals for an
// absolute payload path lifted from a script body (via ExtractExecTarget).
// It returns SignalInterpreterInTmp when the payload is under a TmpDir, and
// exactly one of SignalExecTargetOrphan (missing on disk) or
// SignalRecentTargetMtime7d (present and modified within the last 7 days).
// resolve maps the logical payload path to its on-disk path (honoring a
// test/collection --root); a nil resolve means identity.
//
// This is the script-class sibling of cron.execTargetSignals: cron lifts
// the command from the schedule line, sysv/motd/netdispatch/atjobs lift it
// from the script body, but the target signals must be identical so the
// same detection rules fire regardless of which locus carries the payload.
func PayloadExecSignals(target string, resolve func(string) string, now time.Time) []string {
	if !strings.HasPrefix(target, "/") {
		return nil
	}
	var out []string
	for _, prefix := range TmpDirs {
		if strings.HasPrefix(target, prefix) {
			out = append(out, SignalInterpreterInTmp)
			break
		}
	}
	resolved := target
	if resolve != nil {
		resolved = resolve(target)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			out = append(out, SignalExecTargetOrphan)
		}
		return out
	}
	if d := now.Sub(info.ModTime().UTC()); d >= 0 && d < 7*24*time.Hour {
		out = append(out, SignalRecentTargetMtime7d)
	}
	return out
}

// AnnotatePayloadExec parses a script-class record's body for the external
// command it invokes and, when that payload is *suspicious* (under /tmp or
// orphan), repoints rec.ExecTarget at the payload and appends the matching
// signals. A benign packaged payload — a sysv script sourcing
// /lib/lsb/init-functions, a dispatcher hook calling a daemon that exists —
// leaves ExecTarget on the file and adds nothing, so false-positive
// behavior on the settled baseline is unchanged.
//
// Modules call this AFTER setting the file-self ExecTarget and BEFORE the
// provenance / live-process annotation, so those key off the repointed
// target. Returns true when it promoted.
//
// Why it exists: sysv/motd/netdispatch/atjobs historically recorded a
// script that runs `/tmp/.x` only as a non-package file and never parsed
// the body, so it never fired interpreter_in_tmp + exec_target_orphan and
// never escalated to the payload_under_tmp_via_persistence (Q7) rule the
// way cron and systemd do. Verified empirically as a coverage gap by the
// nspawn lab's per-implant gate (validate-catalog.py).
func AnnotatePayloadExec(rec *Record, body []byte, resolve func(string) string, now time.Time, maxSize int64) bool {
	target := ExtractExecTarget(body)
	if target == "" {
		return false
	}
	sigs := PayloadExecSignals(target, resolve, now)
	// Promote only on the /tmp-payload shape — the documented coverage gap.
	// A non-tmp orphan reference alone is left as-is (ExecTarget stays the
	// file): a benign job/init script may name a binary that is simply
	// absent in a chroot/appliance/test view, and firing exec_target_orphan
	// on every such reference is the FP economics these loci must avoid. The
	// dangling-/tmp case additionally carries exec_target_orphan, which is
	// exactly what payload_under_tmp_via_persistence needs.
	inTmp := false
	for _, s := range sigs {
		if s == SignalInterpreterInTmp {
			inTmp = true
			break
		}
	}
	if !inTmp {
		return false
	}
	rec.ExecTarget = target
	rec.ExecTargetSHA256 = ""
	resolved := target
	if resolve != nil {
		resolved = resolve(target)
	}
	if sum, ok := HashFileCapped(resolved, maxSize); ok {
		rec.ExecTargetSHA256 = sum
	}
	rec.Signals = DedupSignals(append(rec.Signals, sigs...))
	return true
}

// UnderTmp reports whether path, once cleaned, sits in one of TmpDirs. The
// cleaning defeats spellings such as "//tmp/x" or "/usr/../tmp/x".
func UnderTmp(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	path = filepath.Clean(path)
	for _, d := range TmpDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// shellKeywords may precede a command inside a compound statement.
var shellKeywords = map[string]bool{
	"if": true, "then": true, "elif": true, "else": true, "while": true,
	"until": true, "do": true, "!": true, "{": true, "(": true,
}

// Commands returns the argv of every simple command in line: each stage of
// each pipeline, inside `sh -c '...'` bodies too, with shell keywords, VAR=
// prefixes and exec wrappers (env, nice, sudo...) removed. line may be a
// whole script body; comment lines are skipped.
func Commands(line string) [][]string {
	return commands(execKeyRE.ReplaceAllString(line, ""), 0)
}

// execKeyRE matches the key of a systemd or desktop-entry command line
// (`ExecStart=-/bin/x`, `Exec=x`), which would otherwise read as a shell
// VAR=value prefix and swallow the command.
var execKeyRE = regexp.MustCompile(`(?m)^[ \t]*Exec[A-Za-z]*[ \t]*=[ \t]*[-@:+!|]*`)

func commands(line string, depth int) [][]string {
	var out [][]string
	for _, stages := range splitPipelines(line) {
		for _, st := range stages {
			if st[0] == '#' {
				continue
			}
			argv := tokenize(strings.TrimLeft(st, "({ \t"))
			for len(argv) > 0 && shellKeywords[argv[0]] {
				argv = argv[1:]
			}
			argv = stripWrappers(argv)
			if len(argv) == 0 {
				continue
			}
			argv[0] = strings.TrimRight(argv[0], ")}")
			if argv[0] == "" {
				continue
			}
			out = append(out, argv)
			if body := inlineScript(argv); body != "" && depth < 3 {
				out = append(out, commands(body, depth+1)...)
			}
		}
	}
	return out
}

// inlineScript returns the script a shell (or su/runuser) runs from its -c
// option: `sh -c '...'`, `bash -lc ...`, `su - user -c '...'`.
func inlineScript(argv []string) string {
	b := base(argv[0])
	if _, shell := rawShells[b]; !shell && b != "su" && b != "runuser" && b != "busybox" {
		return ""
	}
	for i, a := range argv[1:] {
		if s, ok := strings.CutPrefix(a, "--command="); ok {
			return s
		}
		short := strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c")
		if (short || a == "--command") && i+2 < len(argv) {
			return argv[i+2]
		}
	}
	return ""
}

// TmpPayload returns the first path under TmpDirs that line EXECUTES: as a
// command (also behind env assignments, wrappers, `cd x &&`, or inside
// `sh -c '...'`), as an interpreter's script argument, or sourced. A path
// that is only an operand (`find /tmp/x -delete`) or a redirection does not
// count.
func TmpPayload(line string) string {
	for _, argv := range Commands(line) {
		if UnderTmp(argv[0]) {
			return argv[0]
		}
		if (argv[0] == "." || argv[0] == "source") && len(argv) > 1 && UnderTmp(argv[1]) {
			return argv[1]
		}
		if p, ok := InterpreterScriptArg(argv); ok && UnderTmp(p) {
			return p
		}
	}
	return ""
}

// PromoteTmpPayload is the central counterpart of AnnotatePayloadExec. Every
// module lifts its own notion of exec_target (usually the first token), so
// `cd / && /tmp/.x`, `FOO=1 /tmp/.x` or `bash /tmp/.x` used to be recorded
// as an innocent packaged binary. When rec.FullExecLine executes something
// under a temp directory and the module has not already said so, exec_target
// is repointed at that payload and the matching signals are added.
func PromoteTmpPayload(rec *Record, p Provenance, now time.Time, maxSize int64) {
	if rec.FullExecLine == "" || UnderTmp(rec.ExecTarget) {
		return
	}
	target := TmpPayload(rec.FullExecLine)
	if target == "" {
		return
	}
	repointTarget(rec, p, nil, target, now, maxSize)
}

// PromoteUnmanagedPayload does the same for a payload outside the temp
// directories: `env /opt/x`, `true && /opt/x`, `timeout 60 /opt/x` or
// `bash /opt/x` used to leave the packaged wrapper as exec_target, with no
// tell at all. When the recorded target is a packaged binary (or none) and
// the command line also executes an existing file that no package owns,
// exec_target is repointed at that file.
//
// Two cases are left alone: a record whose target is its own file (the
// script itself already carries the tell), and an unmodified packaged file,
// since vendor scripts call optional and generated helpers.
func PromoteUnmanagedPayload(rec *Record, p Provenance, resolve func(string) string, now time.Time, maxSize int64) {
	if p == nil || rec.FullExecLine == "" || rec.ExecTarget == rec.Locus {
		return
	}
	for _, s := range rec.Signals {
		if s == SignalNonPackagePath || s == SignalInterpreterInTmp {
			return
		}
	}
	if _, st := p.LookupPath(rec.Locus); st == PkgStatusOwned && len(VerifyTarget(p, rec.Locus)) == 0 {
		return
	}
	if target := UnmanagedPayload(rec.FullExecLine, p, resolve); target != "" {
		repointTarget(rec, p, resolve, target, now, maxSize)
	}
}

// UnmanagedPayload returns the first existing regular file that line
// executes or sources and that no package owns.
func UnmanagedPayload(line string, p Provenance, resolve func(string) string) string {
	unmanaged := func(path string, needExec bool) bool {
		if !strings.HasPrefix(path, "/") {
			return false
		}
		if _, st := p.LookupPath(path); st != PkgStatusOrphan {
			return false
		}
		real := path
		if resolve != nil {
			real = resolve(path)
		}
		info, err := os.Stat(real)
		return err == nil && info.Mode().IsRegular() && (!needExec || info.Mode().Perm()&0o111 != 0)
	}
	for _, argv := range Commands(line) {
		if unmanaged(argv[0], true) {
			return argv[0]
		}
		if (argv[0] == "." || argv[0] == "source") && len(argv) > 1 && unmanaged(argv[1], false) {
			return argv[1]
		}
		if s, ok := InterpreterScriptArg(argv); ok && unmanaged(s, false) {
			return s
		}
	}
	return ""
}

// repointTarget makes target the record's exec_target and replaces every
// field and signal that described the previous one.
func repointTarget(rec *Record, p Provenance, resolve func(string) string, target string, now time.Time, maxSize int64) {
	real := target
	if resolve != nil {
		real = resolve(target)
	}
	rec.ExecTarget = target
	rec.ExecTargetSHA256, _ = HashFileCapped(real, maxSize)
	rec.ExecTargetPkg, rec.ExecTargetPkgStatus = "", ""
	kept := rec.Signals[:0:0]
	for _, s := range rec.Signals {
		switch s {
		case SignalNonPackagePath, SignalExecTargetOrphan, SignalRecentTargetMtime7d, SignalUnqualifiedExecTarget:
		default:
			kept = append(kept, s)
		}
	}
	rec.Signals = append(kept, PayloadExecSignals(filepath.Clean(target), resolve, now)...)
	AnnotateExecTargetProvenance(rec, p, target)
}

// SettleVendorRecord drops tells that mean nothing in an unmodified packaged
// file. Vendor files name helpers that are not installed (a udev rule for
// /bin/udevadm, a logrotate hook for an absent init script) and tmpfiles.d
// entries copy skeleton files into place. A missing helper cannot run; the
// moment someone creates it, it exists, no package owns it, and the record
// is flagged again. Temp-directory targets are never excused. A script the
// package itself generated is excused only while its content is intact.
func SettleVendorRecord(rec *Record, p Provenance, resolve func(string) string) {
	if p == nil || len(rec.Signals) == 0 {
		return
	}
	settleWSLGenerator(rec, os.Readlink, hostHasWSLInit)
	if _, st := p.LookupPath(rec.Locus); st != PkgStatusOwned || len(VerifyTarget(p, rec.Locus)) > 0 {
		return
	}
	benign := false
	if strings.HasPrefix(rec.ExecTarget, "/") && !UnderTmp(rec.ExecTarget) {
		real := rec.ExecTarget
		if resolve != nil {
			real = resolve(real)
		}
		info, err := os.Stat(real)
		benign = errors.Is(err, fs.ErrNotExist) || err == nil && info.IsDir() ||
			isGeneratedHelper(rec.ExecTarget, real)
	}
	kept := rec.Signals[:0:0]
	for _, s := range rec.Signals {
		switch {
		case s == SignalTmpfilesWritesPersistence:
		case benign && (s == SignalNonPackagePath || s == SignalExecTargetOrphan):
		default:
			kept = append(kept, s)
		}
	}
	rec.Signals = kept
}
