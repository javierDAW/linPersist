package sysv

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestSysvCoverage(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/rc.local":            "-> rc.d/rc.local",
		"etc/rc.d/rc.local":       "#!/bin/sh\n/tmp/p\n",
		"etc/rc.d/init.d/net":     "#!/bin/sh\ntrue\n",
		"etc/init.d":              "-> rc.d/init.d",
		"etc/rc.d/init.d/alias":   "-> net",
		"etc/rc.d/init.d/evil":    "-> ../../../opt/evil",
		"opt/evil":                "#!/bin/sh\n",
		"etc/rc.d/rc3.d/S99plain": "#!/bin/sh\ntrue\n",
		"etc/rc.d/rc3.d/S10net":   "-> ../init.d/net",
		"etc/local.d/x.start":     "#!/bin/sh\ntrue\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root}))
	if n := len(testutil.Find(recs, "/etc/rc.local")); n != 0 {
		t.Error("rc.local emitted under both names")
	}
	for _, l := range []string{"/etc/rc.d/rc.local", "/etc/init.d/net", "/etc/init.d/evil", "/etc/rc.d/rc3.d/S99plain", "/etc/local.d/x.start"} {
		testutil.One(t, recs, l)
	}
	for _, l := range []string{"/etc/init.d/alias", "/etc/rc.d/init.d/net", "/etc/rc.d/rc3.d/S10net"} {
		if len(testutil.Find(recs, l)) != 0 {
			t.Errorf("%s duplicates another record", l)
		}
	}
}
