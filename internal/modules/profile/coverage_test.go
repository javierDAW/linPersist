package profile

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestProfileCoverage(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/bashrc":               "/tmp/p &\n",
		"etc/environment":          "LD_PRELOAD=\"/opt/x.so:/opt/y.so\"\n",
		"etc/profile.d/a.bak.sh":   "true\n",
		"etc/passwd":               "pg:x:26:26::/var/lib/pg:/bin/sh\n",
		"var/lib/pg/.bash_logout":  "trap -- '/tmp/t x' 0\n",
		"home/eve/.bashrc":         "-> dotfiles/bashrc",
		"home/eve/dotfiles/bashrc": "true\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root}))
	testutil.One(t, recs, "/etc/bashrc")
	testutil.One(t, recs, "/etc/profile.d/a.bak.sh")
	testutil.One(t, recs, "/home/eve/.bashrc")
	if r := testutil.One(t, recs, "/etc/environment"); r.ExecTarget != "/opt/x.so" || !testutil.Has(r, core.SignalEnvHookSet) {
		t.Errorf("LD_PRELOAD in /etc/environment: %q %v", r.ExecTarget, r.Signals)
	}
	found := false
	for _, r := range testutil.Find(recs, "/var/lib/pg/.bash_logout") {
		if testutil.Has(r, core.SignalTrapCommandInTmp) && testutil.Has(r, core.SignalTrapExitHandler) {
			found = true
		}
	}
	if !found {
		t.Error("trap -- '...' 0 not recognized")
	}
}
