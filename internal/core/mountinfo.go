package core

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// Mount-shadow detection closes part of the gap between what a disk walk
// sees and what lies on disk. The agent reads through mounts, like any
// other process: when a persistence file is the target of a single-file bind
// or overlay mount, the bytes it hashes are the mounted ones and the file
// underneath stays hidden. The signal records that. It is advisory (triage
// enrichment), never a Q7 verdict on its own: some container and snap setups
// bind single files legitimately. Mounts over whole persistence directories
// are the job of the mounts module.

// Mount is one mountinfo entry.
type Mount struct {
	Root   string // path within the filesystem that is mounted here
	Point  string
	FSType string
	Source string
}

// ParseMountInfo parses /proc/<pid>/mountinfo (proc(5)). Malformed lines
// are skipped.
func ParseMountInfo(r io.Reader) ([]Mount, error) {
	var out []Mount
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || !strings.HasPrefix(f[4], "/") {
			continue
		}
		m := Mount{Root: unescapeMountField(f[3]), Point: unescapeMountField(f[4])}
		for i := 5; i+2 < len(f); i++ { // optional fields end at "-"
			if f[i] == "-" {
				m.FSType, m.Source = f[i+1], unescapeMountField(f[i+2])
				break
			}
		}
		out = append(out, m)
	}
	return out, sc.Err()
}

// BuildMountShadowSet reads /proc/self/mountinfo and returns the set of
// mount-point paths whose mount point is a REGULAR FILE — i.e. a
// single-file bind or overlay, NOT a directory mount. Directory mounts
// (the bulk of mountinfo: /proc, /sys, tmpfs, container/WSL dir overlays)
// are excluded, which is the precise discriminator: masking ONE packaged
// file with a payload is the anti-forensic shape; mounting a directory is
// ordinary plumbing. Returns an empty (non-nil) set on any read error.
func BuildMountShadowSet() map[string]struct{} {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return map[string]struct{}{}
	}
	defer f.Close()
	return parseMountShadowSet(f, func(p string) bool {
		info, err := os.Lstat(p)
		return err == nil && info.Mode().IsRegular()
	})
}

// parseMountShadowSet is the testable core: it keeps the mount points that
// isRegularFile reports to be files.
func parseMountShadowSet(r io.Reader, isRegularFile func(string) bool) map[string]struct{} {
	out := map[string]struct{}{}
	mounts, _ := ParseMountInfo(r) // partial data still helps an advisory signal
	for _, m := range mounts {
		if isRegularFile(m.Point) {
			out[m.Point] = struct{}{}
		}
	}
	return out
}

// MountShadowSignals returns the mount_shadows_path signal when locus is a
// single-file mount target in set, else nil. Called from the emit sink for
// every record's Locus (memoized set, one mountinfo read per run).
func MountShadowSignals(locus string, set map[string]struct{}) []string {
	if locus == "" || set == nil {
		return nil
	}
	if _, ok := set[locus]; ok {
		return []string{SignalMountShadowsPath}
	}
	return nil
}

// unescapeMountField decodes the octal escapes the kernel uses in
// mountinfo path fields.
func unescapeMountField(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	repl := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return repl.Replace(s)
}
