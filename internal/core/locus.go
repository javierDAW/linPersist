package core

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// locus.go holds the filesystem conventions every collector shares: which
// directory entries are leftovers, how a symlinked locus is resolved, where
// user homes live, and how a file body is split into lines. They used to be
// copied into each module, and the copies all shared the same blind spots.

// packagingLeftoverSuffixes are the suffixes package managers and config
// tools append when they park an old or new copy next to the live file. No
// consumer of the directories we walk loads them. ".bak" is deliberately
// absent: cronie, NetworkManager, grub-mkconfig and the kubelet all load
// "x.bak", so skipping it would be a free hiding place.
var packagingLeftoverSuffixes = []string{
	"~", ".rpmsave", ".rpmnew", ".rpmorig",
	".dpkg-old", ".dpkg-new", ".dpkg-dist", ".dpkg-tmp", ".dpkg-bak",
	".dpkg-backup", ".dpkg-remove", ".dpkg-divert",
	".ucf-old", ".ucf-new", ".ucf-dist",
}

// IsPackagingLeftover reports whether name is a package-manager or editor
// backup. The match is on the SUFFIX: a name that merely contains the marker
// ("a.dpkg-old.sh", "a.rpmnew.conf") is loaded by the daemon and is kept.
func IsPackagingLeftover(name string) bool {
	for _, s := range packagingLeftoverSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// SkipDirEntry is the default filter for drop-in directories whose consumer
// ignores hidden files: dotfiles and packaging leftovers are skipped.
// Modules whose consumer loads dotfiles (dbus, polkit, XDG autostart) must
// call IsPackagingLeftover instead.
func SkipDirEntry(name string) bool {
	return strings.HasPrefix(name, ".") || IsPackagingLeftover(name)
}

// StatLocus is the os.Lstat replacement for a persistence locus. The
// consumers we model (cron, sshd, PAM, bash, sudo, ld.so...) open their
// files with a plain open(2), so a symlinked locus is live; describing the
// link and skipping it as "not regular" hides it.
//
// When path is a symlink to a regular file the target's FileInfo is
// returned. In every other case the Lstat result is returned unchanged, so
// callers keep their "!IsRegular -> skip" check.
//
// A link owned by an unprivileged user is followed only if that user could
// have read the target anyway (they own it, or it is world-readable).
// Otherwise ~/.bashrc -> /etc/shadow would make a root collector copy
// secrets into its own output.
func StatLocus(path string) (os.FileInfo, error) {
	li, err := os.Lstat(path)
	if err != nil || li.Mode()&os.ModeSymlink == 0 {
		return li, err
	}
	ti, err := os.Stat(path)
	if err != nil || !ti.Mode().IsRegular() {
		return li, nil
	}
	lst, lok := li.Sys().(*syscall.Stat_t)
	tst, tok := ti.Sys().(*syscall.Stat_t)
	if lok && tok && lst.Uid != 0 && tst.Uid != lst.Uid && ti.Mode().Perm()&0o004 == 0 {
		return li, nil
	}
	return ti, nil
}

// LinkTarget returns the target of path when path is a symlink, else "".
func LinkTarget(path string) string {
	t, err := os.Readlink(path)
	if err != nil {
		return ""
	}
	return t
}

// HomeDirs returns the logical home directories of a host other than /root:
// every directory under /home plus every home recorded in /etc/passwd.
// Service accounts (/var/lib/postgresql, /var/www, /srv/git...) can carry
// authorized_keys, shell rc files and user units too, and live outside
// /home. resolve maps a logical path to its on-disk path; nil is identity.
// The result is sorted and free of duplicates, and holds only directories
// that exist.
func HomeDirs(resolve func(string) string) []string {
	if resolve == nil {
		resolve = func(p string) string { return p }
	}
	seen := map[string]struct{}{"/": {}, "/root": {}}
	var out []string
	add := func(p string) {
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		if info, err := os.Stat(resolve(p)); err == nil && info.IsDir() {
			out = append(out, p)
		}
	}
	if ents, err := os.ReadDir(resolve("/home")); err == nil {
		for _, e := range ents {
			add(filepath.Join("/home", e.Name()))
		}
	}
	if raw, err := ReadFileCapped(resolve("/etc/passwd"), 16<<20); err == nil {
		sc := NewLineScanner(raw)
		for sc.Scan() {
			f := strings.Split(sc.Text(), ":")
			if len(f) >= 6 && strings.HasPrefix(f[5], "/") {
				add(filepath.Clean(f[5]))
			}
		}
	}
	sort.Strings(out)
	return out
}

// LineScanner iterates over the lines of an in-memory file. It mirrors the
// bufio.Scanner surface the modules use, minus the token-size limit: with
// bufio.Scanner one overlong line ends the scan, and everything after it is
// lost without a trace. The input is already bounded by ReadFileCapped.
type LineScanner struct {
	rest []byte
	line []byte
	done bool
}

// NewLineScanner returns a LineScanner over b. b must not be modified while
// scanning.
func NewLineScanner(b []byte) *LineScanner {
	return &LineScanner{rest: b, done: len(b) == 0}
}

// Scan advances to the next line and reports whether there is one.
func (s *LineScanner) Scan() bool {
	if s.done {
		return false
	}
	if i := bytes.IndexByte(s.rest, '\n'); i >= 0 {
		s.line, s.rest = s.rest[:i], s.rest[i+1:]
		s.done = len(s.rest) == 0
	} else {
		s.line, s.rest, s.done = s.rest, nil, true
	}
	s.line = bytes.TrimSuffix(s.line, []byte{'\r'})
	return true
}

// Text returns the current line without its terminator.
func (s *LineScanner) Text() string { return string(s.line) }

// Bytes returns the current line without its terminator. The slice aliases
// the input.
func (s *LineScanner) Bytes() []byte { return s.line }

// DistinctDirs drops from dirs every entry that is the same directory as an
// earlier one, or that does not exist. On a merged-/usr host /lib/systemd and
// /usr/lib/systemd are one directory; walking both doubles every record.
func DistinctDirs(resolve func(string) string, dirs []string) []string {
	var out []string
	var infos []os.FileInfo
next:
	for _, d := range dirs {
		info, err := os.Stat(resolve(d))
		if err != nil {
			if !os.IsNotExist(err) {
				out = append(out, d) // let the caller report the error
			}
			continue
		}
		for _, prev := range infos {
			if os.SameFile(prev, info) {
				continue next
			}
		}
		infos = append(infos, info)
		out = append(out, d)
	}
	return out
}

// defaultPath is the search order for a bare command name.
var defaultPath = []string{
	"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/games",
}

// LookPath resolves a bare command name against the default PATH. It returns
// the logical path, or "" when name is not bare or is not found.
func LookPath(resolve func(string) string, name string) string {
	if name == "" || strings.Contains(name, "/") {
		return ""
	}
	for _, d := range defaultPath {
		p := filepath.Join(d, name)
		if info, err := os.Stat(resolve(p)); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}
