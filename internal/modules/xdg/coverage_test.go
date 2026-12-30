package xdg

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

// An ordinary entry names its program without a path. It must not look like
// an implant, and must still get its package owner.
func TestBareExecIsResolvedThroughPath(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"usr/bin/nm-applet":                 "x",
		"etc/xdg/autostart/nm.desktop":      "[Desktop Entry]\nExec=nm-applet\n",
		"etc/xdg/autostart/absent.desktop":  "[Desktop Entry]\nExec=not-installed --x\n",
		"etc/xdg/autostart/gone.desktop":    "[Desktop Entry]\nExec=/opt/gone\n",
		"etc/xdg/autostart/.hidden.desktop": "[Desktop Entry]\nExec=/opt/gone\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root, Provenance: testutil.Owned{"/usr/bin/nm-applet": "nm"}}))
	nm := testutil.One(t, recs, "/etc/xdg/autostart/nm.desktop")
	if nm.ExecTarget != "/usr/bin/nm-applet" || nm.ExecTargetPkg != "nm" {
		t.Errorf("not resolved: target=%q pkg=%q", nm.ExecTarget, nm.ExecTargetPkg)
	}
	for _, l := range []string{"nm", "absent"} {
		r := testutil.One(t, recs, "/etc/xdg/autostart/"+l+".desktop")
		if testutil.Has(r, core.SignalExecTargetOrphan) || testutil.Has(r, core.SignalNonPackagePath) {
			t.Errorf("%s: false positive %v", l, r.Signals)
		}
	}
	for _, l := range []string{"gone", ".hidden"} {
		if r := testutil.One(t, recs, "/etc/xdg/autostart/"+l+".desktop"); !testutil.Has(r, core.SignalExecTargetOrphan) {
			t.Errorf("%s: missing orphan signal %v", l, r.Signals)
		}
	}
}
