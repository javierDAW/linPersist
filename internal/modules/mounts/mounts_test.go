package mounts

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestCollect(t *testing.T) {
	f := filepath.Join(t.TempDir(), "mountinfo")
	body := `22 1 8:1 / / rw - ext4 /dev/sda1 rw
23 22 0:21 / /proc rw - proc proc rw
24 22 8:2 / /home rw - ext4 /dev/sda2 rw
25 22 0:30 / /etc/cron.d rw,relatime shared:5 - tmpfs tmpfs rw
26 22 8:1 /opt/fake /etc/systemd/system\040x rw - ext4 /dev/sda1 rw
27 23 8:1 /opt/empty /proc/4242 rw - ext4 /dev/sda1 rw
28 22 8:1 /opt/f /etc/pam.d/sshd rw - ext4 /dev/sda1 rw
29 22 0:31 / /etc/cron.dx rw - tmpfs tmpfs rw
30 22 0:32 / /home/bob/.ssh rw - tmpfs tmpfs rw
31 23 0:33 / /proc/sys/fs/binfmt_misc rw - binfmt_misc binfmt_misc rw
broken
`
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	recs := testutil.Collect(t, New(Options{
		MountInfo: f,
		IsDir:     func(p string) bool { return p != "/etc/pam.d/sshd" },
	}))
	want := map[string]string{
		"/etc/cron.d":           core.SignalPersistenceDirMounted,
		"/etc/systemd/system x": core.SignalPersistenceDirMounted,
		"/home/bob/.ssh":        core.SignalPersistenceDirMounted,
		"/proc/4242":            core.SignalProcPidMounted,
	}
	if len(recs) != len(want) {
		t.Errorf("%d records, want %d: %+v", len(recs), len(want), recs)
	}
	for locus, sig := range want {
		if r := testutil.One(t, recs, locus); !testutil.Has(r, sig) {
			t.Errorf("%s: signals %v, want %s", locus, r.Signals, sig)
		}
	}
	if s := testutil.One(t, recs, "/etc/cron.d").ContentSnippet; s != "tmpfs on /etc/cron.d type tmpfs (root /)" {
		t.Errorf("snippet = %q", s)
	}
}

func TestCollectReportsMissingMountInfo(t *testing.T) {
	err := New(Options{MountInfo: "/no/such/file"}).Collect(context.Background(), func(core.Record) {})
	if err == nil {
		t.Error("missing mountinfo must be an error, not a clean result")
	}
}
