package sysusers

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestSysusersUIDZeroSpellings(t *testing.T) {
	for line, want := range map[string]bool{
		"u a 0": true, "u! a 0:0": true, "u a 00:wheel": true, "u root 0": false, "u a 10:0": false, "g a 0": false, "u a -": false,
	} {
		root := testutil.Tree(t, map[string]string{"run/sysusers.d/x.conf": line + "\n"})
		r := testutil.One(t, testutil.Collect(t, New(Options{Root: root})), "/run/sysusers.d/x.conf")
		if got := testutil.Has(r, core.SignalSysusersUIDZero); got != want {
			t.Errorf("%q: uid-zero signal = %v, want %v", line, got, want)
		}
	}
}
