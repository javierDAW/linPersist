// Package sudoers normalization and parsing helpers.
//
// Sudoers line kinds (see sudoers(5)):
//
//   - blank / comment (excluding #include / #includedir)
//   - #include <path>, @include <path>
//   - #includedir <path>, @includedir <path>
//   - <Kind>_Alias NAME = members         (User_Alias, Runas_Alias,
//     Host_Alias, Cmnd_Alias)
//   - Defaults[scope] <param>[=value]
//   - <user> <host>=(<runas>) [<TAGS>] <commands>     (user spec)
//
// Canonical form rules feed content_norm_sha256:
//
//   - Strip leading/trailing whitespace, then quote-aware whitespace
//     collapse + strip-around-equals.
//   - #include / #includedir: drop the leading '#'.
//   - Alias lines: sort members alphabetically; join with ", ".
//   - Defaults and user specs: whitespace-normalized only.
package sudoers

import (
	"sort"
	"strings"

	"github.com/jarmidaw/linpersist/internal/core"
)

// lineKind classifies a parsed sudoers line.
type lineKind int

const (
	lineEmpty lineKind = iota
	lineInclude
	lineAlias
	lineDefaults
	lineUserSpec
)

// parsedLine is the structured view of one non-comment, non-blank line.
type parsedLine struct {
	kind  lineKind
	raw   string // original line after right-trim
	canon string // canonical form (input to content_norm_sha256)
}

// includeDirective splits an include line into its keyword and path. Both
// spellings are accepted: "#include" (historic) and "@include" (sudo 1.9.1+),
// followed by any blank.
func includeDirective(t string) (keyword, path string, ok bool) {
	if t == "" || t[0] != '#' && t[0] != '@' {
		return "", "", false
	}
	i := strings.IndexAny(t, " \t")
	if i < 0 {
		return "", "", false
	}
	if keyword = t[1:i]; keyword != "include" && keyword != "includedir" {
		return "", "", false
	}
	return keyword, strings.Trim(strings.TrimSpace(t[i:]), `"`), true
}

// isLeadingComment reports whether the line, after left-trim, is a comment.
// "#include"/"#includedir" are directives, and "#<digits>" is a user spec
// that names the user by uid ("#1000 ALL=(ALL) NOPASSWD: ALL").
func isLeadingComment(s string) bool {
	t := strings.TrimLeft(s, " \t")
	if !strings.HasPrefix(t, "#") {
		return false
	}
	if _, _, ok := includeDirective(t); ok {
		return false
	}
	return !(len(t) > 1 && t[1] >= '0' && t[1] <= '9')
}

// logicalLines joins backslash-continued lines, as sudo does before parsing.
// A comment line does not continue.
func logicalLines(raw []byte) []string {
	var out []string
	sc := core.NewLineScanner(raw)
	for sc.Scan() {
		line := sc.Text()
		for !isLeadingComment(line) && strings.HasSuffix(line, "\\") && sc.Scan() {
			line = line[:len(line)-1] + sc.Text()
		}
		out = append(out, line)
	}
	return out
}

// aliasKeywords are the four alias-introducer tokens recognized by
// sudoers (case-sensitive per sudoers(5)).
var aliasKeywords = []string{
	"User_Alias",
	"Runas_Alias",
	"Host_Alias",
	"Cmnd_Alias",
}

// startsWithAliasKeyword reports whether s begins with a known alias
// keyword followed by whitespace.
func startsWithAliasKeyword(s string) bool {
	for _, k := range aliasKeywords {
		if strings.HasPrefix(s, k+" ") || strings.HasPrefix(s, k+"\t") {
			return true
		}
	}
	return false
}

// normalizeLine performs quote-aware whitespace collapse and
// whitespace-around-equals stripping. Used for every non-empty,
// non-comment line as the first canonicalization step.
func normalizeLine(s string) string {
	s = strings.TrimSpace(s)
	var out strings.Builder
	out.Grow(len(s))
	inQ := false
	i := 0
	n := len(s)
	for i < n {
		c := s[i]
		switch {
		case c == '"':
			inQ = !inQ
			out.WriteByte(c)
			i++
		case (c == ' ' || c == '\t') && !inQ:
			// Run of whitespace: consume.
			for i < n && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			// Strip around '=': emit nothing if the previous emitted
			// byte was '=' or the next byte is '='.
			lastIsEq := out.Len() > 0 && out.String()[out.Len()-1] == '='
			nextIsEq := i < n && s[i] == '='
			if lastIsEq || nextIsEq {
				continue
			}
			out.WriteByte(' ')
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

// canonicalizeAlias takes an already-whitespace-normalized alias
// line and sorts its members alphabetically. Input is expected to
// match `<Kind>_Alias NAME=member,...` after normalizeLine.
func canonicalizeAlias(norm string) string {
	eq := strings.IndexByte(norm, '=')
	if eq < 0 {
		return norm
	}
	left := norm[:eq+1]
	right := norm[eq+1:]
	members := strings.Split(right, ",")
	for i := range members {
		members[i] = strings.TrimSpace(members[i])
	}
	sort.Strings(members)
	return left + strings.Join(members, ", ")
}

// parseLine classifies and canonicalizes one source line.
// Returns parsedLine with kind=lineEmpty for blanks and non-include
// comments; callers skip those.
func parseLine(rawLine string) parsedLine {
	raw := strings.TrimRight(rawLine, " \t\r")
	t := strings.TrimLeft(raw, " \t")
	if t == "" {
		return parsedLine{kind: lineEmpty}
	}
	if isLeadingComment(t) {
		return parsedLine{kind: lineEmpty}
	}
	if _, _, ok := includeDirective(t); ok {
		// Canonical = strip the leading '#' or '@'.
		canon := normalizeLine(t[1:])
		return parsedLine{kind: lineInclude, raw: raw, canon: canon}
	}
	norm := normalizeLine(raw)
	if startsWithAliasKeyword(norm) {
		return parsedLine{kind: lineAlias, raw: raw, canon: canonicalizeAlias(norm)}
	}
	if strings.HasPrefix(norm, "Defaults") {
		// Defaults, Defaults:user, Defaults>host, Defaults@!cmd etc.
		return parsedLine{kind: lineDefaults, raw: raw, canon: norm}
	}
	return parsedLine{kind: lineUserSpec, raw: raw, canon: norm}
}

// command is one entry of a user spec's command list.
type command struct {
	text     string // command and arguments, tags and runas removed
	nopasswd bool   // the NOPASSWD tag is in effect for this entry
	negated  bool   // "!cmd"
}

// splitTop splits s on sep outside quotes, parentheses and \-escapes.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, start, inQ := 0, 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			inQ = !inQ
		case inQ:
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case c == sep && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// sudoTags are the Tag_Spec keywords that may precede a command.
var sudoTags = []string{
	"NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "NOSETENV", "SETENV",
	"NOLOG_INPUT", "LOG_INPUT", "NOLOG_OUTPUT", "LOG_OUTPUT",
	"NOFOLLOW", "FOLLOW", "NOMAIL", "MAIL", "NOINTERCEPT", "INTERCEPT",
}

// cutTag removes a leading "TAG:" (blanks before the colon are legal, blanks
// after it are optional).
func cutTag(s string) (tag, rest string) {
	for _, t := range sudoTags {
		if r, ok := strings.CutPrefix(s, t); ok {
			if r = strings.TrimLeft(r, " \t"); strings.HasPrefix(r, ":") {
				return t, strings.TrimLeft(r[1:], " \t")
			}
		}
	}
	return "", s
}

// isOptionSpec reports whether tok starts with an Option_Spec keyword.
func isOptionSpec(tok string) bool {
	k, _, _ := strings.Cut(strings.TrimSpace(tok), "=")
	switch k {
	case "ROLE", "TYPE", "TIMEOUT", "NOTBEFORE", "NOTAFTER", "CWD", "CHROOT",
		"PRIVS", "LIMITPRIVS", "APPARMOR_PROFILE":
		return true
	}
	return false
}

// specCommands parses the command list of a canonical user-spec or alias
// line: everything after '='. Runas specs, tags and Option_Spec settings are
// removed; a tag stays in effect for the entries that follow it, as in
// sudoers(5). Returns nil when the line has no '='.
func specCommands(canon string) []command {
	eq := strings.IndexByte(canon, '=')
	if eq < 0 {
		return nil
	}
	list := canon[eq+1:]
	// A trailing comment ("... ALL # ticket 42"). "#<digits>" is a uid.
	for i := 1; i < len(list); i++ {
		if list[i] == '#' && list[i-1] == ' ' && !(i+1 < len(list) && list[i+1] >= '0' && list[i+1] <= '9') {
			list = list[:i]
			break
		}
	}
	var out []command
	nopasswd := false
	for _, e := range splitTop(list, ',') {
		e = strings.TrimSpace(e)
		for {
			if strings.HasPrefix(e, "(") {
				end := strings.IndexByte(e, ')')
				if end < 0 {
					break
				}
				e = strings.TrimSpace(e[end+1:])
				continue
			}
			tag, rest := cutTag(e)
			if tag != "" {
				switch tag {
				case "NOPASSWD":
					nopasswd = true
				case "PASSWD":
					nopasswd = false
				}
				e = rest
				continue
			}
			// Option_Spec: CWD=/x, TIMEOUT=5m, ROLE=r, NOTAFTER=...
			if head, tail, ok := strings.Cut(e, " "); ok && isOptionSpec(head) {
				e = strings.TrimSpace(tail)
				continue
			}
			break
		}
		c := command{nopasswd: nopasswd}
		if strings.HasPrefix(e, "!") {
			c.negated = true
			e = strings.TrimSpace(strings.TrimLeft(e, "!"))
		}
		if c.text = e; e != "" {
			out = append(out, c)
		}
	}
	return out
}

// lineCommands returns the commands of every host clause of a user spec
// ("alice web=... : db=...") or of an alias line.
func lineCommands(pl parsedLine) []command {
	if pl.kind != lineUserSpec {
		return specCommands(pl.canon)
	}
	var out []command
	clause := ""
	for _, part := range splitTop(pl.canon, ':') {
		// Only a ':' followed by "Host_List =" starts a new clause; the
		// one in "NOPASSWD:" belongs to the current one.
		host, _, hasEq := strings.Cut(strings.TrimSpace(part), "=")
		if clause != "" && hasEq && !strings.ContainsAny(host, "/(!") && !isOptionSpec(host) {
			out = append(out, specCommands(clause)...)
			clause = part
			continue
		}
		if clause == "" {
			clause = part
		} else {
			clause += ":" + part
		}
	}
	return append(out, specCommands(clause)...)
}

// authenticateDisabled reports a "Defaults !authenticate": every grant in
// the Defaults scope becomes passwordless without a NOPASSWD in sight.
func authenticateDisabled(pl parsedLine) bool {
	if pl.kind != lineDefaults {
		return false
	}
	_, params, _ := strings.Cut(pl.canon, " ")
	for _, p := range splitTop(params, ',') {
		if strings.ReplaceAll(strings.TrimSpace(p), " ", "") == "!authenticate" {
			return true
		}
	}
	return false
}

// hasNoPasswd reports whether the line grants anything under a NOPASSWD tag.
func hasNoPasswd(pl parsedLine) bool {
	if pl.kind == lineDefaults {
		return false
	}
	for _, c := range lineCommands(pl) {
		if c.nopasswd {
			return true
		}
	}
	return false
}

// hasAllCommands reports whether the command list grants the reserved
// word ALL.
func hasAllCommands(pl parsedLine) bool {
	if pl.kind == lineDefaults {
		return false
	}
	for _, c := range lineCommands(pl) {
		if c.text == "ALL" && !c.negated {
			return true
		}
	}
	return false
}

// gtfoShellEscape is the curated set of binary basenames whose mere
// presence in a NOPASSWD grant yields a password-less root shell
// (GTFOBins sudo shell-escapes). Deliberately EXCLUDES commonly-scoped
// legitimate admin binaries (systemctl, service, docker, git, package
// managers): those are GTFOBins too, but NOPASSWD grants on them are
// ubiquitous on managed fleets, so they are left to LFA rather than a
// noisy Q7 row. See SignalSudoersNopasswdGtfobin.
var gtfoShellEscape = map[string]bool{
	"vi": true, "vim": true, "view": true, "vimdiff": true, "rvim": true,
	"nano": true, "pico": true, "ed": true, "ex": true,
	"less": true, "more": true, "man": true, "pager": true,
	"awk": true, "gawk": true, "mawk": true, "nawk": true, "sed": true,
	"find": true, "env": true, "xargs": true,
	"tar": true, "zip": true, "cpio": true,
	"python": true, "python2": true, "python3": true,
	"perl": true, "ruby": true, "lua": true, "php": true, "node": true,
	"gdb": true, "nmap": true, "tmux": true, "screen": true,
	"ftp": true, "tclsh": true, "expect": true, "byebug": true,
	// duel-2 backlog: stable documented GTFOBins-sudo shell-escapes the
	// curated set was missing. rsync (-e/--rsh), socat (EXEC), openssl
	// (engine/prime via enc), busybox (applet shells), cpulimit (-f),
	// flock/ionice/nice/nohup/timeout/stdbuf/setarch/taskset/unshare/env
	// run an arbitrary command as the target user. Deliberately STILL
	// excludes systemctl/service/docker/git (ubiquitous legit NOPASSWD
	// grants -> LFA, not Q7).
	"rsync": true, "socat": true, "openssl": true, "busybox": true,
	"cpulimit": true, "flock": true, "ionice": true, "nice": true,
	"nohup": true, "timeout": true, "stdbuf": true, "setarch": true,
	"taskset": true, "unshare": true, "watch": true, "make": true,
}

// unrestrictedShell is the set of programs that ARE a root shell when the
// grant leaves their arguments open. With fixed arguments
// ("/bin/sh /opt/backup.sh") the grant is scoped, so it is not flagged.
var unrestrictedShell = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true,
	"ash": true, "fish": true, "su": true,
}

// nopasswdGtfobin reports whether any command granted WITHOUT a password is
// a shell or a curated shell-escape GTFOBin, by basename of its first token.
func nopasswdGtfobin(pl parsedLine) bool {
	for _, c := range lineCommands(pl) {
		if !c.nopasswd || c.negated {
			continue
		}
		bin, args, _ := strings.Cut(c.text, " ")
		if slash := strings.LastIndexByte(bin, '/'); slash >= 0 {
			bin = bin[slash+1:]
		}
		if gtfoShellEscape[bin] || gtfoShellEscape[strings.TrimRight(bin, "0123456789.")] {
			return true
		}
		if unrestrictedShell[bin] && (args == "" || args == `""` || strings.Contains(args, "*")) {
			return true
		}
	}
	return false
}
