package cron

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestCronCoverage(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/crontab":             "-> ../opt/tab",
		"opt/tab":                 "* * * * * root /bin/true\n",
		"etc/cron.d/x.bak":        "SHELL=/dev/shm/sh\n* * * * * root FOO=1 \"/opt/my job\" a\n",
		"etc/crontabs/root":       "* * * * * python3.11 /opt/x.py\n",
		"etc/periodic/daily/job":  "#!/bin/sh\n/tmp/p\n",
		"var/spool/cron/tabs/eve": "@reboot cd / && /tmp/p\n",
		"var/spool/cron/crontabs": "-> ../../../etc/crontabs",
	})
	recs := testutil.Collect(t, New(Options{Root: root, Provenance: testutil.Owned{}}))

	testutil.One(t, recs, "/etc/crontab")
	bak := testutil.Find(recs, "/etc/cron.d/x.bak")
	if len(bak) != 2 {
		t.Fatalf("x.bak (loaded by cronie): %d records, want 2", len(bak))
	}
	if bak[0].FullExecLine != "/dev/shm/sh" {
		t.Errorf("SHELL= not offered to the payload scan: %q", bak[0].FullExecLine)
	}
	if bak[1].ExecTarget != "/opt/my job" {
		t.Errorf("exec_target = %q", bak[1].ExecTarget)
	}
	// The directory reached twice (Alpine symlink) is walked once.
	n := len(testutil.Find(recs, "/etc/crontabs/root")) + len(testutil.Find(recs, "/var/spool/cron/crontabs/root"))
	if n != 1 {
		t.Errorf("root's table emitted %d times", n)
	}
	for _, r := range recs {
		if r.ExecTarget == "python3.11" && !testutil.Has(r, core.SignalInterpreterRunsOrphanScript) {
			t.Errorf("versioned interpreter not looked through: %v", r.Signals)
		}
	}
	for _, l := range []string{"/etc/periodic/daily/job", "/var/spool/cron/tabs/eve"} {
		if got := core.TmpPayload(testutil.One(t, recs, l).FullExecLine); got != "/tmp/p" {
			t.Errorf("%s: payload %q, want /tmp/p", l, got)
		}
	}
}
