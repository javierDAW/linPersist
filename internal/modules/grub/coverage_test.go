package grub

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestGrubCoverage(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/default/grub":         "GRUB_CMDLINE_LINUX=\"quiet init=/tmp/i\"\\",
		"etc/default/grub.d/x.cfg": "GRUB_CMDLINE_LINUX_DEFAULT=\"init=/opt/i\"\n",
		"etc/grub.d/99_x":          "#!/bin/sh\n/tmp/p\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root}))
	for l, want := range map[string]string{"/etc/default/grub": "/tmp/i", "/etc/default/grub.d/x.cfg": "/opt/i"} {
		if r := testutil.One(t, recs, l); r.ExecTarget != want || !testutil.Has(r, core.SignalGrubCmdlineInit) {
			t.Errorf("%s: %q %v", l, r.ExecTarget, r.Signals)
		}
	}
	if r := testutil.One(t, recs, "/etc/grub.d/99_x"); core.TmpPayload(r.FullExecLine) != "/tmp/p" {
		t.Error("grub.d script body not offered to the payload scan")
	}
}
