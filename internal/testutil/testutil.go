// Package testutil holds helpers shared by the module tests.
package testutil

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
)

// Tree builds a fixture root. A key is a path relative to it; a value that
// starts with "-> " makes a symlink, anything else a file (0755 when it
// starts with "#!", 0644 otherwise).
func Tree(t *testing.T, entries map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, body := range entries {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, ok := strings.CutPrefix(body, "-> "); ok {
			err = os.Symlink(target, full)
		} else {
			mode := os.FileMode(0o644)
			if strings.HasPrefix(body, "#!") {
				mode = 0o755
			}
			err = os.WriteFile(full, []byte(body), mode)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// Collect runs m and returns its records in emission order.
func Collect(t *testing.T, m core.Module) []core.Record {
	t.Helper()
	var out []core.Record
	if err := m.Collect(context.Background(), func(r core.Record) { out = append(out, r) }); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return out
}

// Find returns the records whose locus is locus.
func Find(recs []core.Record, locus string) []core.Record {
	var out []core.Record
	for _, r := range recs {
		if r.Locus == locus {
			out = append(out, r)
		}
	}
	return out
}

// One returns the single record at locus and fails the test otherwise.
func One(t *testing.T, recs []core.Record, locus string) core.Record {
	t.Helper()
	got := Find(recs, locus)
	if len(got) != 1 {
		t.Fatalf("%s: %d records, want 1", locus, len(got))
	}
	return got[0]
}

// Has reports whether r carries signal.
func Has(r core.Record, signal string) bool {
	for _, s := range r.Signals {
		if s == signal {
			return true
		}
	}
	return false
}

// Owned is a Provenance that knows exactly these paths; every other
// absolute path is an orphan. A value of "tampered" makes VerifyPath report
// a digest mismatch.
type Owned map[string]string

func (Owned) Warmup(context.Context) {}

func (o Owned) LookupPath(p string) (string, core.PkgStatus) {
	if !strings.HasPrefix(p, "/") {
		return "", core.PkgStatusUnknown
	}
	if v, ok := o[p]; ok {
		return v, core.PkgStatusOwned
	}
	return "", core.PkgStatusOrphan
}

func (o Owned) VerifyPath(p string) core.PkgVerifyStatus {
	switch v, ok := o[p]; {
	case !ok:
		return core.PkgVerifyNotOwned
	case v == "tampered":
		return core.PkgVerifyMismatched
	}
	return core.PkgVerifyMatched
}
