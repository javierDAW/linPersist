package kmod

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestInstallDirectiveBehindModprobe(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/modprobe.d/a.conf": "install a /sbin/modprobe --ignore-install a; /opt/p\n",
		"etc/modprobe.d/b.conf": "remove b /opt/q x\n",
		"etc/modprobe.d/c.conf": "install c /sbin/modprobe --ignore-install c && { /sbin/modprobe c-oss ; : ; }\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root}))
	for file, want := range map[string]string{"a": "/opt/p", "b": "/opt/q", "c": ""} {
		r := testutil.One(t, recs, "/etc/modprobe.d/"+file+".conf")
		if r.ExecTarget != want || testutil.Has(r, core.SignalKmodInstallDirective) != (want != "") {
			t.Errorf("%s: exec_target %q, want %q (%v)", file, r.ExecTarget, want, r.Signals)
		}
	}
}
