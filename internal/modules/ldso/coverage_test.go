package ldso

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestLdsoCoverage(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/ld.so.preload":       "-> ../opt/pre",
		"opt/pre":                 "/opt/a.so:/opt/b.so evil.so\n",
		"opt/real.so":             "x",
		"opt/a.so":                "-> real.so",
		"usr/lib/evil.so":         "x",
		"etc/ld.so.conf":          "include ld.so.conf.d/*.conf\ninclude /opt/conf/*\n",
		"etc/ld.so.conf.d/a.conf": "/usr/local/lib\n",
		"opt/conf/x":              "/opt/lib\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root, Provenance: testutil.Owned{}}))
	var targets []string
	for _, r := range testutil.Find(recs, "/etc/ld.so.preload") {
		targets = append(targets, r.ExecTarget)
		if r.ExecTarget == "/opt/a.so" && r.ExecTargetSHA256 == "" {
			t.Error("symlinked library was not hashed")
		}
	}
	want := []string{"/opt/a.so", "/opt/b.so", "/usr/lib/evil.so"}
	if len(targets) != len(want) {
		t.Fatalf("targets = %v, want %v", targets, want)
	}
	for i := range want {
		if targets[i] != want[i] {
			t.Errorf("targets = %v, want %v", targets, want)
		}
	}
	testutil.One(t, recs, "/etc/ld.so.conf.d/a.conf")
	testutil.One(t, recs, "/opt/conf/x")
}
