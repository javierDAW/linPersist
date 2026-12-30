package core

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"
)

// Helpers every collector module needs. They live here so that a fix reaches
// all of them at once.

// SnippetMax is the length limit of Record.ContentSnippet, in bytes.
const SnippetMax = 256

// Snippet cuts s to SnippetMax bytes.
func Snippet(s string) string {
	if len(s) <= SnippetMax {
		return s
	}
	return s[:SnippetMax]
}

// ErrnoCode is the RecordError code for a failed read or stat.
func ErrnoCode(err error) string {
	switch {
	case errors.Is(err, ErrFileTooLarge):
		return "SIZE_LIMIT"
	case errors.Is(err, fs.ErrNotExist):
		return "ENOENT"
	case errors.Is(err, fs.ErrPermission):
		return "EACCES"
	default:
		return "IO_ERROR"
	}
}

// AppendUnique appends name to sigs unless it is already there.
func AppendUnique(sigs []string, name string) []string {
	for _, s := range sigs {
		if s == name {
			return sigs
		}
	}
	return append(sigs, name)
}

// IsSystemPath reports whether p is in a directory that only root should own.
func IsSystemPath(p string) bool {
	for _, prefix := range []string{"/etc/", "/usr/", "/lib/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// FileSignals returns the signals that come from a file's own metadata: how
// recent it is, whether anyone can write to it and, when rootOwned is
// expected, whether another user owns it.
func FileSignals(info os.FileInfo, now time.Time, rootOwned bool) []string {
	var out []string
	delta := now.Sub(info.ModTime().UTC())
	switch {
	case delta >= 0 && delta < 7*24*time.Hour:
		out = append(out, SignalRecentMtime7d)
	case delta >= 7*24*time.Hour && delta < 30*24*time.Hour:
		out = append(out, SignalRecentMtime30d)
	}
	if info.Mode().Perm()&0o002 != 0 {
		out = append(out, SignalWorldWritable)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && rootOwned {
		out = append(out, SignalNonRootOwner)
	}
	return out
}
