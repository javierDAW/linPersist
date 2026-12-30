package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cachedSetupFont = `#!/bin/sh

setfont '/usr/share/consolefonts/Uni2-Fixed16.psf.gz' 

if ls /dev/fb* >/dev/null 2>/dev/null; then
    for i in /dev/vcs[0-9]*; do
        { :
            setfont '/etc/console-setup/cached_Uni2-Fixed16.psf.gz' -m '/etc/console-setup/cached_ISO-8859-1.acm.gz' 
        } < /dev/tty${i#/dev/vcs} > /dev/tty${i#/dev/vcs}
    done
fi

mkdir -p /run/console-setup
> /run/console-setup/font-loaded
for i in /dev/vcs[0-9]*; do
    { :
printf '\033%%G' 
    } < /dev/tty${i#/dev/vcs} > /dev/tty${i#/dev/vcs}
done
`

const cachedSetupTerminal = `#!/bin/sh

{ :
printf '\033%%G' 
} < /dev/tty${1#vcs} > /dev/tty${1#vcs}
`

func TestGeneratedHelper(t *testing.T) {
	font := "/etc/console-setup/cached_setup_font.sh"
	for name, tc := range map[string]struct {
		path, body string
		want       bool
	}{
		"font":            {font, cachedSetupFont, true},
		"terminal":        {"/etc/console-setup/cached_setup_terminal.sh", cachedSetupTerminal, true},
		"other path":      {"/etc/console-setup/x.sh", cachedSetupFont, false},
		"appended line":   {font, cachedSetupFont + "/opt/x\n", false},
		"same line":       {font, strings.Replace(cachedSetupFont, "done\n", "done; /opt/x\n", 1), false},
		"comment":         {font, cachedSetupFont + "# x\n", false},
		"carriage return": {font, cachedSetupFont + "done\r/opt/x\n", false},
		"font argument":   {font, "setfont '/usr/share/consolefonts/a.gz' $(/opt/x)\n", false},
		"font traversal":  {font, "setfont '/usr/share/consolefonts/../../../opt/x'\n", false},
		"other redirect":  {font, "> /etc/cron.d/x\n", false},
		"path override":   {font, "PATH=/opt\n" + cachedSetupFont, false},
		"empty":           {font, "", false},
		"padded":          {font, cachedSetupFont + strings.Repeat("\n", 20<<10) + "/opt/x\n", false},
	} {
		real := filepath.Join(t.TempDir(), "s.sh")
		if err := os.WriteFile(real, []byte(tc.body), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := isGeneratedHelper(tc.path, real); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if isGeneratedHelper(font, filepath.Join(t.TempDir(), "absent")) {
		t.Error("absent file accepted")
	}
}

func TestWSLGenerator(t *testing.T) {
	const locus = "/run/systemd/system-generators/wsl-generator"
	const own = "80 77 0:2 /init /init ro - rootfs rootfs ro\n"
	for name, tc := range map[string]struct {
		locus, link, mounts string
		flagged             bool
	}{
		"wsl":            {locus, "/init", own, false},
		"other name":     {"/run/systemd/system-generators/x", "/init", own, true},
		"other target":   {locus, "/opt/x", own, true},
		"regular file":   {locus, "", own, true},
		"init on disk":   {locus, "/init", "", true},
		"init bind":      {locus, "/init", "80 77 8:1 /opt/x /init ro - ext4 /dev/sda ro\n", true},
		"init overmount": {locus, "/init", own + "81 80 8:1 /opt/x /init ro - ext4 /dev/sda ro\n", true},
	} {
		r := Record{Locus: tc.locus, ExecTarget: tc.locus, Signals: []string{SignalSystemdGenerator, SignalNonPackagePath}}
		settleWSLGenerator(&r, func(string) (string, error) {
			if tc.link == "" {
				return "", os.ErrInvalid
			}
			return tc.link, nil
		}, func() bool { return isWSLInitMount(strings.NewReader(tc.mounts)) })
		flagged := strings.Contains(strings.Join(r.Signals, ","), SignalNonPackagePath)
		if flagged != tc.flagged || r.Signals[0] != SignalSystemdGenerator {
			t.Errorf("%s: signals %v, want flagged=%v", name, r.Signals, tc.flagged)
		}
	}
}
