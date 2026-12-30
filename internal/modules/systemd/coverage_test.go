package systemd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
)

func buildTree(t *testing.T, files, links map[string]string) string {
	t.Helper()
	root := t.TempDir()
	mk := func(p string) string {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		return full
	}
	for p, body := range files {
		if err := os.WriteFile(mk(p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for p, target := range links {
		if err := os.Symlink(target, mk(p)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func collectAll(t *testing.T, root string) map[string]core.Record {
	t.Helper()
	out := map[string]core.Record{}
	err := New(Options{Root: root}).Collect(context.Background(), func(r core.Record) {
		if _, dup := out[r.Locus]; dup {
			t.Errorf("locus %s emitted twice", r.Locus)
		}
		out[r.Locus] = r
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Everything systemd loads must leave a record, however it is linked in.
func TestCollectReachesEveryLoadedFile(t *testing.T) {
	unit := "[Service]\nExecStart=/bin/true\n"
	root := buildTree(t, map[string]string{
		"usr/lib/systemd/system/a.service":             unit,
		"etc/systemd/system/.cache":                    unit,
		"etc/systemd/system/service.d/all.conf":        "[Service]\nExecStartPre=/tmp/p\n",
		"opt/drop/x.conf":                              unit,
		"opt/y.conf":                                   unit,
		"opt/gen":                                      "#!/bin/sh\n",
		"usr/local/lib/systemd/system/local.service":   unit,
		"run/systemd/transient/run-1.service":          unit,
		"home/eve/.local/share/systemd/user/u.service": unit,
		"etc/passwd":                                   "git:x:9:9::/srv/git:/bin/sh\n",
		"srv/git/.config/systemd/user/g.service":       unit,
	}, map[string]string{
		"lib":                                   "usr/lib", // merged /usr
		"etc/systemd/system/b.service":          "/etc/systemd/system/.cache",
		"etc/systemd/system/dbus-alias.service": "/usr/lib/systemd/system/a.service",
		"etc/systemd/system/a.service.d":        "../../../opt/drop",
		"etc/systemd/system/c.service.d/l.conf": "../../../../opt/y.conf",
		"etc/systemd/system-generators/g":       "../../../opt/gen",
	})
	got := collectAll(t, root)
	for _, l := range []string{
		"/usr/lib/systemd/system/a.service",
		"/etc/systemd/system/b.service",
		"/etc/systemd/system/service.d/all.conf",
		"/etc/systemd/system/a.service.d/x.conf",
		"/etc/systemd/system/c.service.d/l.conf",
		"/etc/systemd/system-generators/g",
		"/usr/local/lib/systemd/system/local.service",
		"/run/systemd/transient/run-1.service",
		"/home/eve/.local/share/systemd/user/u.service",
		"/srv/git/.config/systemd/user/g.service",
	} {
		if _, ok := got[l]; !ok {
			t.Errorf("no record for %s", l)
		}
	}
	for _, l := range []string{"/lib/systemd/system/a.service", "/etc/systemd/system/dbus-alias.service"} {
		if _, ok := got[l]; ok {
			t.Errorf("%s duplicates a record already emitted", l)
		}
	}
}

func TestExecParsing(t *testing.T) {
	root := buildTree(t, map[string]string{
		"etc/systemd/system/quoted.service": "[Service]\nExecStart=|\"/tmp/a b\" -d\n",
		"etc/systemd/system/second.service": "[Service]\nType=oneshot\nExecStart=/bin/true\nExecStart=/tmp/p\n",
		"etc/systemd/system/cont.service":   "[Service]\nExecStart=/bin/a \\\n# note \\\n; note\n  /b\nUser=eve\n",
		"etc/systemd/system/env.service":    "[Service]\nEnvironment=A=1 \"LD_PRELOAD=/dev/shm/x.so\"\nExecStart=/bin/true\n",
		"etc/systemd/system/envok.service":  "[Service]\nEnvironment=LD_PRELOAD=/usr/lib/libjemalloc.so\nExecStart=/bin/true\n",
		"usr/lib/libjemalloc.so":            "x",
	}, nil)
	got := collectAll(t, root)
	if et := got["/etc/systemd/system/quoted.service"].ExecTarget; et != "/tmp/a b" {
		t.Errorf("quoted ExecStart: exec_target %q", et)
	}
	has := func(unit, sig string) bool {
		return strings.Contains(" "+strings.Join(got["/etc/systemd/system/"+unit].Signals, " ")+" ", " "+sig+" ")
	}
	if !has("second.service", core.SignalSystemdAuxExecUnmanaged) {
		t.Error("the second ExecStart was not examined")
	}
	if !has("env.service", core.SignalSystemdEnvInjection) {
		t.Error("LD_PRELOAD from /dev/shm not flagged")
	}
	if has("envok.service", core.SignalSystemdEnvInjection) {
		t.Error("a preload of unknown provenance outside tmp must stay silent")
	}
	if c := string(Normalize([]byte("[Service]\nExecStart=/bin/a \\\n# note \\\n; note\n  /b\nUser=eve\n"))); strings.Contains(c, "note") || !strings.Contains(c, "/b") || !strings.Contains(c, "User=eve") {
		t.Errorf("comment inside a continuation mishandled:\n%s", c)
	}
}
