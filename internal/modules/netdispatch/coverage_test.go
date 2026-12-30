package netdispatch

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestDispatcherDirs(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"usr/lib/NetworkManager/dispatcher.d/x":  "#!/bin/sh\n",
		"etc/networkd-dispatcher/routable.d/50x": "#!/bin/sh\n",
		"etc/ppp/ip-up.local":                    "#!/bin/sh\n",
	})
	if n := len(testutil.Collect(t, New(Options{Root: root}))); n != 3 {
		t.Errorf("%d records, want 3", n)
	}
}
