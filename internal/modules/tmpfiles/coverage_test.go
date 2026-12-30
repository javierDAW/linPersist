package tmpfiles

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestTmpfilesWritesPersistence(t *testing.T) {
	for line, want := range map[string]bool{
		`f /etc/cron.d/x 0644 root root - "* * * * * root /opt/p"`: true,
		`w+ /etc/ld.so.preload - - - - /opt/x.so`:                  true,
		`L+ /etc/systemd/system/x.service - - - - /opt/x`:          true,
		`f^ /root/.ssh/authorized_keys 0600 root root - ssh.root`:  false,
		`f /etc/cron.d/x 0644 root root -`:                         false,
		`d /etc/cron.d 0755 root root - -`:                         false,
		`C /etc/nsswitch.conf - - - - /usr/share/x`:                false,
	} {
		root := testutil.Tree(t, map[string]string{"etc/tmpfiles.d/x.conf": line + "\n"})
		r := testutil.One(t, testutil.Collect(t, New(Options{Root: root})), "/etc/tmpfiles.d/x.conf")
		if got := testutil.Has(r, core.SignalTmpfilesWritesPersistence); got != want {
			t.Errorf("%q: signal = %v, want %v", line, got, want)
		}
	}
}
