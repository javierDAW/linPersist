package core

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// apk records a symlink's digest over its target text, and packages the
// account databases that every useradd rewrites.
func TestApkVerifySymlinksAndAccountDBs(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"lib/apk/db", "etc/pam.d"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	z := func(s string) string {
		sum := sha1.Sum([]byte(s))
		return "Z:Q1" + base64.StdEncoding.EncodeToString(sum[:]) + "\n"
	}
	files := map[string]string{
		"etc/alpine-release":   "3.20\n",
		"etc/pam.d/base":       "orig",
		"etc/pam.d/edited":     "changed",
		"etc/shadow":           "root:x\nnew:x\n",
		"lib/apk/db/installed": "P:shadow\nF:etc\nR:shadow\n" + z("root:x\n") + "F:etc/pam.d\nR:base\n" + z("orig") + "R:edited\n" + z("orig") + "R:link\n" + z("base") + "R:moved\n" + z("base") + "\n",
	}
	for p, b := range files {
		if err := os.WriteFile(filepath.Join(root, p), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for l, target := range map[string]string{"link": "base", "moved": "edited"} {
		if err := os.Symlink(target, filepath.Join(root, "etc/pam.d", l)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("etc", filepath.Join(root, "etc64")); err != nil {
		t.Fatal(err)
	}
	r := NewResolver(nil, WithProvenanceRoot(root))
	r.Warmup(context.Background())
	for p, want := range map[string]PkgVerifyStatus{
		"/etc/pam.d/base":   PkgVerifyMatched,
		"/etc/pam.d/edited": PkgVerifyMismatched,
		"/etc/pam.d/link":   PkgVerifyMatched,
		"/etc/pam.d/moved":  PkgVerifyMismatched,
		"/etc/shadow":       PkgVerifyNotOwned,
		// The same files through a symlinked directory.
		"/etc64/pam.d/base":   PkgVerifyMatched,
		"/etc64/pam.d/edited": PkgVerifyMismatched,
		"/etc64/shadow":       PkgVerifyNotOwned,
	} {
		if got := r.VerifyPath(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}
