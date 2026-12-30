package pam

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestPamModulesAreResolved(t *testing.T) {
	const sec = "usr/lib/x86_64-linux-gnu/security/"
	root := testutil.Tree(t, map[string]string{
		sec + "pam_unix.so":     "x",
		sec + "pam_evil.so":     "x",
		"etc/authselect/system": "auth required \\\n pam_unix.so\n",
		"etc/pam.d/system-auth": "-> ../authselect/system",
		"etc/pam.d/evil":        "auth optional pam_evil.so\n",
		"etc/pam.d/rel":         "auth optional ../../../../../tmp/x.so\n",
		"etc/pam.d/exec":        "auth optional pam_exec.so quiet expose_authtok /opt/log.sh a\n",
		"usr/lib/pam.d/vendor":  "session optional pam_missing.so\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root, Provenance: testutil.Owned{"/" + sec + "pam_unix.so": "tampered"}}))

	if r := testutil.One(t, recs, "/etc/pam.d/system-auth"); !testutil.Has(r, core.SignalPackageFileTampered) {
		t.Errorf("backdoored pam_unix.so: %q %v", r.ExecTarget, r.Signals)
	}
	if r := testutil.One(t, recs, "/etc/pam.d/evil"); !testutil.Has(r, core.SignalNonPackagePath) {
		t.Errorf("planted module: %q %v", r.ExecTarget, r.Signals)
	}
	if r := testutil.One(t, recs, "/etc/pam.d/rel"); !testutil.Has(r, core.SignalInterpreterInTmp) {
		t.Errorf("relative escape: %q %v", r.ExecTarget, r.Signals)
	}
	if r := testutil.One(t, recs, "/etc/pam.d/exec"); r.ExecTarget != "/opt/log.sh" || r.FullExecLine != "/opt/log.sh a" {
		t.Errorf("pam_exec: %q %q", r.ExecTarget, r.FullExecLine)
	}
	if r := testutil.One(t, recs, "/usr/lib/pam.d/vendor"); r.ExecTarget != "pam_missing.so" || len(r.ExecTargetPkgStatus) != 0 {
		t.Errorf("unresolvable module must stay as written: %+v", r)
	}
}
