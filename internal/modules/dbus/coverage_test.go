package dbus

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestUserLevelServices(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"home/eve/.local/share/dbus-1/services/x.service": "[D-BUS Service]\nName=x\nExec=/bin/sh -c /tmp/p\n",
	})
	r := testutil.One(t, testutil.Collect(t, New(Options{Root: root})), "/home/eve/.local/share/dbus-1/services/x.service")
	if core.TmpPayload(r.FullExecLine) != "/tmp/p" {
		t.Errorf("Exec= not offered to the payload scan: %q", r.FullExecLine)
	}
}
