package core

import (
	"regexp"
	"strings"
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
