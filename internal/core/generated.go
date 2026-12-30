package core

import (
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
)

// consoleSetupLine matches every line setupcon(1) writes to its cached
// scripts, and nothing else: loading a console font, switching the terminal
// to UTF-8 and the loop around both.
var consoleSetupLine = regexp.MustCompile(`^(` + strings.Join([]string{
	`#!/bin/sh`,
	`setfont( -[um]| '(/usr/share/console(fonts|trans)|/etc/console-setup)/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*')+`,
	`printf '\\033%%[G@]'`,
	`if ls /dev/fb\* >/dev/null 2>/dev/null; then`,
	`for i in /dev/vcs\[0-9\]\*; do`,
	`\{ :`,
	`\} < /dev/tty\$\{(i#/dev/vcs|1#vcs)\} > /dev/tty\$\{(i#/dev/vcs|1#vcs)\}`,
	`done`,
	`fi`,
	`mkdir -p /run/console-setup`,
	`> /run/console-setup/font-loaded`,
}, `|`) + `)?$`)

// generatedHelpers are scripts that a package writes at install time and
// then runs from its own files, so no package owns them. The path is not
// enough to trust one: every line has to be one the generator writes.
var generatedHelpers = map[string]*regexp.Regexp{
	"/etc/console-setup/cached_setup_font.sh":     consoleSetupLine,
	"/etc/console-setup/cached_setup_terminal.sh": consoleSetupLine,
}

// isGeneratedHelper reports whether path, whose contents are at real, is a
// known generated script that nobody has added to.
func isGeneratedHelper(path, real string) bool {
	line := generatedHelpers[path]
	if line == nil {
		return false
	}
	body, err := ReadFileCapped(real, 16<<10)
	if err != nil || len(body) == 0 {
		return false
	}
	for _, l := range strings.Split(string(body), "\n") {
		if !line.MatchString(strings.TrimSpace(l)) {
			return false
		}
	}
	return true
}

// wslGenerators are the links WSL creates at every boot so that its own init
// runs as a systemd generator.
var wslGenerators = map[string]bool{
	"/run/systemd/system-generators/wsl-generator":    true,
	"/run/systemd/user-generators/wsl-user-generator": true,
}

// settleWSLGenerator drops the no-package tell from WSL's own generators. The
// name is not enough: the locus has to link to /init, and /init has to be the
// copy WSL mounts from outside the distribution.
func settleWSLGenerator(rec *Record, readlink func(string) (string, error), wslInit func() bool) {
	if !wslGenerators[rec.Locus] || rec.ExecTarget != rec.Locus {
		return
	}
	if target, err := readlink(rec.Locus); err != nil || target != "/init" || !wslInit() {
		return
	}
	kept := rec.Signals[:0:0]
	for _, s := range rec.Signals {
		if s != SignalNonPackagePath {
			kept = append(kept, s)
		}
	}
	rec.Signals = kept
}

// hostHasWSLInit reports whether this is a WSL kernel with WSL's /init.
var hostHasWSLInit = sync.OnceValue(func() bool {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil || !strings.Contains(strings.ToLower(string(release)), "microsoft") {
		return false
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer f.Close()
	return isWSLInitMount(f)
})

// isWSLInitMount reports whether the topmost mount at /init is the single
// file that WSL shares from its initial root filesystem.
func isWSLInitMount(mountinfo io.Reader) bool {
	mounts, err := ParseMountInfo(mountinfo)
	if err != nil {
		return false
	}
	found := false
	for _, m := range mounts {
		if m.Point == "/init" {
			found = m.FSType == "rootfs" && m.Root == "/init"
		}
	}
	return found
}
