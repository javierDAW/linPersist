package modset

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/modules/atjobs"
	"github.com/jarmidaw/linpersist/internal/modules/confexec"
	"github.com/jarmidaw/linpersist/internal/modules/cron"
	"github.com/jarmidaw/linpersist/internal/modules/dbus"
	"github.com/jarmidaw/linpersist/internal/modules/kmod"
	"github.com/jarmidaw/linpersist/internal/modules/motd"
	"github.com/jarmidaw/linpersist/internal/modules/netdispatch"
	"github.com/jarmidaw/linpersist/internal/modules/pam"
	"github.com/jarmidaw/linpersist/internal/modules/pkgrepo"
	"github.com/jarmidaw/linpersist/internal/modules/profile"
	"github.com/jarmidaw/linpersist/internal/modules/runtimeinit"
	"github.com/jarmidaw/linpersist/internal/modules/ssh"
	"github.com/jarmidaw/linpersist/internal/modules/systemd"
	"github.com/jarmidaw/linpersist/internal/modules/sysv"
	"github.com/jarmidaw/linpersist/internal/modules/udev"
	"github.com/jarmidaw/linpersist/internal/modules/webroot"
	"github.com/jarmidaw/linpersist/internal/modules/xdg"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

// TestWrappedPayloadsStayVisible plants the same unmanaged payload behind
// common wrappers in every module that runs a command. Looking only at the
// first word of the line would see a packaged binary and stay silent.
func TestWrappedPayloadsStayVisible(t *testing.T) {
	bins := []string{"env", "true", "nice", "nohup", "timeout", "setsid", "sh", "bash", "sudo"}
	owned := testutil.Owned{}
	for _, b := range bins {
		owned["/usr/bin/"+b], owned["/bin/"+b] = "coreutils", "coreutils"
	}
	p := core.Provenance(owned)
	sites := []struct {
		name, path, before, after string
		make                      func(root string) core.Module
	}{
		{"cron", "etc/cron.d/x", "* * * * * root ", "\n", func(r string) core.Module { return cron.New(cron.Options{Root: r, Provenance: p}) }},
		{"cron.daily", "etc/cron.daily/x", "#!/bin/sh\n", "\n", func(r string) core.Module { return cron.New(cron.Options{Root: r, Provenance: p}) }},
		{"at", "var/spool/cron/atjobs/a00001", "#!/bin/sh\n", "\n", func(r string) core.Module { return atjobs.New(atjobs.Options{Root: r, Provenance: p}) }},
		{"systemd", "etc/systemd/system/x.service", "[Service]\nExecStart=/bin/sh -c '", "'\n", func(r string) core.Module { return systemd.New(systemd.Options{Root: r, Provenance: p}) }},
		{"udev", "etc/udev/rules.d/9.rules", `ACTION=="add", RUN+="/bin/sh -c '`, "'\"\n", func(r string) core.Module { return udev.New(udev.Options{Root: r, Provenance: p}) }},
		{"profile", "etc/profile.d/x.sh", "", "\n", func(r string) core.Module { return profile.New(profile.Options{Root: r, Provenance: p}) }},
		{"motd", "etc/update-motd.d/99", "#!/bin/sh\n", "\n", func(r string) core.Module { return motd.New(motd.Options{Root: r, Provenance: p}) }},
		{"sysv", "etc/init.d/x", "#!/bin/sh\n", "\n", func(r string) core.Module { return sysv.New(sysv.Options{Root: r, Provenance: p}) }},
		{"rc.local", "etc/rc.local", "#!/bin/sh\n", "\n", func(r string) core.Module { return sysv.New(sysv.Options{Root: r, Provenance: p}) }},
		{"netdispatch", "etc/NetworkManager/dispatcher.d/9", "#!/bin/sh\n", "\n", func(r string) core.Module { return netdispatch.New(netdispatch.Options{Root: r, Provenance: p}) }},
		{"pam_exec", "etc/pam.d/sshd", "session optional pam_exec.so ", "\n", func(r string) core.Module { return pam.New(pam.Options{Root: r, Provenance: p}) }},
		{"modprobe", "etc/modprobe.d/x.conf", "install usb ", "\n", func(r string) core.Module { return kmod.New(kmod.Options{Root: r, Provenance: p}) }},
		{"ssh command=", "root/.ssh/authorized_keys", `command="`, "\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh c\n", func(r string) core.Module { return ssh.New(ssh.Options{Root: r, Provenance: p}) }},
		{"sshrc", "etc/ssh/sshrc", "", "\n", func(r string) core.Module { return ssh.New(ssh.Options{Root: r, Provenance: p}) }},
		{"xdg", "etc/xdg/autostart/x.desktop", "[Desktop Entry]\nType=Application\nExec=sh -c '", "'\n", func(r string) core.Module { return xdg.New(xdg.Options{Root: r, Provenance: p}) }},
		{"dbus", "usr/share/dbus-1/system-services/x.service", "[D-BUS Service]\nName=x\nExec=/bin/sh -c '", "'\n", func(r string) core.Module { return dbus.New(dbus.Options{Root: r, Provenance: p}) }},
		{"mail alias", "etc/aliases", `x: "|`, "\"\n", func(r string) core.Module { return confexec.New(confexec.Options{Root: r, Provenance: p}) }},
		{"logrotate", "etc/logrotate.d/x", "/l {\npostrotate\n", "\nendscript\n}\n", func(r string) core.Module { return confexec.New(confexec.Options{Root: r, Provenance: p}) }},
	}
	wrappers := map[string]string{
		"plain":   "/opt/evil",
		"env":     "/usr/bin/env A=1 /opt/evil",
		"and":     "/bin/true && /opt/evil",
		"seq":     "/bin/true; /opt/evil",
		"timeout": "/usr/bin/timeout 60 /opt/evil",
		"bare":    "nice -n 5 /opt/evil",
		"inline":  "/bin/sh -c '/bin/true; /opt/evil'",
		"nohup":   "/usr/bin/nohup /opt/evil &",
		"script":  "/bin/bash /opt/evil",
	}
	suspicious := []string{
		core.SignalNonPackagePath, core.SignalExecTargetOrphan, core.SignalInterpreterRunsOrphanScript,
		core.SignalSystemdAuxExecUnmanaged,
	}
	for _, s := range sites {
		for w, cmd := range wrappers {
			if s.name == "pam_exec" && w != "inline" && strings.ContainsAny(cmd, "&;") {
				continue // pam_exec runs no shell
			}
			if w == "inline" && strings.Contains(s.before, "sh -c") {
				continue // quotes do not nest
			}
			root := testutil.Tree(t, map[string]string{
				s.path: s.before + cmd + s.after, "opt/evil": "#!/bin/sh\n", "bin/sh": "x", "bin/bash": "x", "bin/true": "x",
				"usr/bin/env": "x", "usr/bin/timeout": "x", "usr/bin/nohup": "x",
			})
			var seen []string
			ok := false
			resolve := func(p string) string { return filepath.Join(root, p) }
			for _, r := range testutil.Collect(t, s.make(root)) {
				core.PromoteUnmanagedPayload(&r, p, resolve, time.Now(), 1<<20) // as the emit sink does
				if r.ExecTarget == r.Locus && testutil.Has(r, core.SignalNonPackagePath) {
					ok = true // the script that runs the payload is itself flagged
				}
				seen = append(seen, r.ExecTarget+" "+strings.Join(r.Signals, ","))
				if r.ExecTarget == "/opt/evil" || testutil.Has(r, core.SignalInterpreterRunsOrphanScript) {
					for _, sig := range suspicious {
						ok = ok || testutil.Has(r, sig)
					}
				}
			}
			if !ok {
				t.Errorf("%s / %s: payload not flagged: %q", s.name, w, seen)
			}
		}
	}
}

// The same lines inside an unmodified packaged file are the vendor's
// business, and packaged programs behind a wrapper are nobody's.
func TestVendorCommandsStaySilent(t *testing.T) {
	root := testutil.Tree(t, map[string]string{"opt/evil": "#!/bin/sh\n", "usr/bin/ok": "#!/bin/sh\n"})
	resolve := func(p string) string { return filepath.Join(root, p) }
	prov := testutil.Owned{"/usr/bin/env": "c", "/usr/bin/ok": "o", "/etc/v": "v", "/etc/t": "tampered"}
	for _, tc := range []struct {
		locus, line string
		want        string
	}{
		{"/etc/v", "/usr/bin/env /opt/evil", "/usr/bin/env"},
		{"/etc/t", "/usr/bin/env /opt/evil", "/opt/evil"},
		{"/etc/x", "/usr/bin/env /usr/bin/ok /opt/evil", "/usr/bin/env"},
		{"/etc/x", "[ -x /opt/evil ] || echo /opt/evil # /opt/evil", "/usr/bin/env"},
		{"/etc/x", "/usr/bin/env /opt/missing", "/usr/bin/env"},
	} {
		r := core.Record{Locus: tc.locus, ExecTarget: "/usr/bin/env", FullExecLine: tc.line}
		core.PromoteUnmanagedPayload(&r, prov, resolve, time.Now(), 1<<20)
		if r.ExecTarget != tc.want {
			t.Errorf("%s %q: exec_target %s, want %s", tc.locus, tc.line, r.ExecTarget, tc.want)
		}
	}
}

// Padding a file past the size cap must leave a flagged record, never
// silence.
func TestOversizedFilesStayVisible(t *testing.T) {
	big := strings.Repeat("# padding\n", 200<<10) // 2 MiB
	for path, mk := range map[string]func(root string) core.Module{
		"etc/cron.d/x":                        func(r string) core.Module { return cron.New(cron.Options{Root: r}) },
		"etc/systemd/system/x.service":        func(r string) core.Module { return systemd.New(systemd.Options{Root: r}) },
		"etc/udev/rules.d/9.rules":            func(r string) core.Module { return udev.New(udev.Options{Root: r}) },
		"etc/pam.d/sshd":                      func(r string) core.Module { return pam.New(pam.Options{Root: r}) },
		"etc/profile.d/x.sh":                  func(r string) core.Module { return profile.New(profile.Options{Root: r}) },
		"root/.ssh/authorized_keys":           func(r string) core.Module { return ssh.New(ssh.Options{Root: r}) },
		"etc/ssh/sshrc":                       func(r string) core.Module { return ssh.New(ssh.Options{Root: r}) },
		"etc/aliases":                         func(r string) core.Module { return confexec.New(confexec.Options{Root: r}) },
		"etc/apt/sources.list":                func(r string) core.Module { return pkgrepo.New(pkgrepo.Options{Root: r}) },
		"var/www/html/s.php":                  func(r string) core.Module { return webroot.New(webroot.Options{Root: r}) },
		"usr/lib/python3/dist-packages/x.pth": func(r string) core.Module { return runtimeinit.New(runtimeinit.Options{Root: r}) },
	} {
		root := testutil.Tree(t, map[string]string{path: big})
		found := false
		for _, r := range testutil.Collect(t, mk(root)) {
			found = found || r.Locus == "/"+path && len(core.OversizedSignals(r)) > 0
		}
		if !found {
			t.Errorf("/%s: padded file left no oversized_unparsed record", path)
		}
	}
}

func TestVendorDanglingReferences(t *testing.T) {
	root := testutil.Tree(t, map[string]string{"opt/there": "x", "opt/dir/f": "x"})
	resolve := func(p string) string { return filepath.Join(root, p) }
	prov := testutil.Owned{"/etc/v": "v", "/etc/t": "tampered"}
	for _, tc := range []struct {
		locus, target string
		flagged       bool
	}{
		{"/etc/v", "/bin/absent", false}, // vendor file, helper not installed
		{"/etc/v", "/opt/dir", false},
		{"/etc/v", "/opt/there", true}, // the helper appeared and nobody owns it
		{"/etc/v", "/tmp/absent", true},
		{"/etc/t", "/bin/absent", true},
		{"/etc/x", "/bin/absent", true},
	} {
		r := core.Record{Locus: tc.locus, ExecTarget: tc.target, Signals: []string{core.SignalNonPackagePath}}
		core.SettleVendorRecord(&r, prov, resolve)
		if got := testutil.Has(r, core.SignalNonPackagePath); got != tc.flagged {
			t.Errorf("%s -> %s: flagged = %v, want %v", tc.locus, tc.target, got, tc.flagged)
		}
	}
}
