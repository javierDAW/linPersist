// Package sshd normalization and parsing helpers.
//
// sshd_config format per sshd_config(5):
//
//	<Keyword> <value>
//	Match <criterion> <value> [<criterion2> <value2> ...]
//
// Keywords and Match-criterion keywords are case-insensitive; values
// are preserved verbatim. Match blocks scope all subsequent
// directives until the next Match line or end of file (see ADR-0004).
package sshd

import (
	"path"
	"strings"

	"github.com/jarmidaw/linpersist/internal/core"
)

// lineKind classifies a parsed sshd_config line.
type lineKind int

const (
	lineEmpty lineKind = iota
	lineDirective
	lineMatch
)

// parsedLine is the structured view of one source line.
type parsedLine struct {
	kind     lineKind
	raw      string // line right-trimmed (for content_sha256 input)
	keyword  string // directive keyword (lineDirective) or "Match" (lineMatch)
	value    string // directive value (lineDirective)
	matchRaw string // criteria portion (lineMatch)
}

// isLeadingComment reports whether s begins with '#' after left-trim.
func isLeadingComment(s string) bool {
	t := strings.TrimLeft(s, " \t")
	return strings.HasPrefix(t, "#")
}

// parseLine classifies one source line. Returns lineEmpty for
// blanks and comment lines; the caller skips those.
func parseLine(rawLine string) parsedLine {
	raw := strings.TrimRight(rawLine, " \t\r")
	t := strings.TrimLeft(raw, " \t")
	if t == "" || isLeadingComment(t) {
		return parsedLine{kind: lineEmpty}
	}
	// Split keyword from rest of line.
	i := 0
	for i < len(t) && (isAlnum(t[i]) || t[i] == '_') {
		i++
	}
	if i == 0 {
		return parsedLine{kind: lineEmpty}
	}
	keyword := t[:i]
	rest := strings.TrimLeft(t[i:], " \t")
	if strings.EqualFold(keyword, "Match") {
		return parsedLine{kind: lineMatch, raw: raw, keyword: keyword, matchRaw: rest}
	}
	return parsedLine{kind: lineDirective, raw: raw, keyword: keyword, value: rest}
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9')
}

// normalizeValue collapses internal whitespace of a directive value
// while preserving double-quoted segments. Trims surrounding
// whitespace.
func normalizeValue(s string) string {
	s = strings.TrimSpace(s)
	var out strings.Builder
	out.Grow(len(s))
	inQ := false
	lastWS := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inQ = !inQ
			out.WriteByte(c)
			lastWS = false
		case (c == ' ' || c == '\t') && !inQ:
			if !lastWS {
				out.WriteByte(' ')
				lastWS = true
			}
		default:
			out.WriteByte(c)
			lastWS = false
		}
	}
	return out.String()
}

// canonicalMatchLine builds the canonical form of a Match line.
// Lowercases the literal "match" keyword AND every alternating
// criterion keyword (User, Group, Host, ...); preserves criterion
// values (usernames, group names, IPs, ports). Output is the
// canonical line that gets prepended to every directive inside the
// block per ADR-0004.
func canonicalMatchLine(matchArgs string) string {
	args := normalizeValue(matchArgs)
	parts := strings.Fields(args)
	for i, p := range parts {
		if i%2 == 0 {
			parts[i] = strings.ToLower(p) // criterion keyword
		} else {
			parts[i] = p // criterion value
		}
	}
	return "match " + strings.Join(parts, " ")
}

// canonicalDirective builds the canonical form of a directive line.
// Lowercases the keyword; whitespace-normalizes the value; prepends
// the active Match canonical (with " : " separator) when scoped.
func canonicalDirective(keyword, value, currentMatch string) string {
	base := strings.ToLower(keyword) + " " + normalizeValue(value)
	base = strings.TrimRight(base, " ")
	if currentMatch != "" {
		return currentMatch + " : " + base
	}
	return base
}

// snippetDirective builds the human-readable snippet for a
// directive: original keyword case, whitespace-normalized value.
func snippetDirective(keyword, value string) string {
	v := normalizeValue(value)
	if v == "" {
		return keyword
	}
	return keyword + " " + v
}

// snippetMatch builds the human-readable snippet for a Match line:
// original keyword case ("Match") + criteria as written (after
// whitespace normalization).
func snippetMatch(keyword, matchArgs string) string {
	v := normalizeValue(matchArgs)
	if v == "" {
		return keyword
	}
	return keyword + " " + v
}

// directiveArgs splits a directive value into its arguments the way sshd
// does for signal purposes: an optional '=' after the keyword is dropped,
// double quotes group and are removed, and an unquoted '#' that starts an
// argument begins a comment. The canonical form (content_norm_sha256) is
// NOT derived from this.
func directiveArgs(value string) []string {
	v := strings.TrimSpace(value)
	v = strings.TrimSpace(strings.TrimPrefix(v, "="))
	var out []string
	for v != "" && v[0] != '#' {
		var arg string
		if v[0] == '"' {
			end := strings.IndexByte(v[1:], '"')
			if end < 0 {
				arg, v = v[1:], ""
			} else {
				arg, v = v[1:1+end], v[2+end:]
			}
		} else if i := strings.IndexAny(v, " \t"); i >= 0 {
			arg, v = v[:i], v[i:]
		} else {
			arg, v = v, ""
		}
		out = append(out, arg)
		v = strings.TrimLeft(v, " \t")
	}
	return out
}

// directiveCommand returns the argv of directives that make sshd run a
// program: AuthorizedKeysCommand, AuthorizedPrincipalsCommand, ForceCommand
// and Subsystem (past the subsystem name). Built-ins such as internal-sftp
// and "none" yield nil. A quoted first argument is a path in its own right,
// blanks included, because that is how both sshd and the shell read it.
func directiveCommand(keyword, value string) []string {
	args := directiveArgs(value)
	switch strings.ToLower(keyword) {
	case "authorizedkeyscommand", "authorizedprincipalscommand", "forcecommand":
	case "subsystem":
		if len(args) < 2 {
			return nil
		}
		args = args[1:]
	default:
		return nil
	}
	if len(args) == 0 || strings.EqualFold(args[0], "none") || args[0] == "internal-sftp" {
		return nil
	}
	return args
}

// directiveExecTarget returns the program a directive runs, or "".
func directiveExecTarget(keyword, value string) string {
	if cmd := directiveCommand(keyword, value); len(cmd) > 0 {
		return cmd[0]
	}
	return ""
}

// directiveSignals returns the static signals derivable from
// keyword+value alone. Signal names go through the core catalog so
// renames stay tip-to-tail consistent; the previous string-literal
// form let normalize.go drift silently from internal/core/signals.go.
//
// PermitRootLogin policy: only the literal "yes" fires the signal.
// The other allow-some-form-of-login values (without-password,
// prohibit-password, forced-commands-only) are NOT flagged here.
// prohibit-password is the OpenSSH default since 7.0, so flagging
// it would dirty LFA across every host in the fleet and obscure the
// rare "yes" -- the actual anti-pattern. Re-evaluate if a separate
// sshd_permit_root_login_keys signal is added for the
// without-password / prohibit-password family.
func directiveSignals(keyword, value string) []string {
	var out []string
	kw := strings.ToLower(keyword)
	val := ""
	args := directiveArgs(value)
	if len(args) > 0 {
		val = strings.ToLower(args[0])
	}
	if kw == "permitrootlogin" && val == "yes" {
		out = append(out, core.SignalSSHDPermitRootLoginYes)
	}
	if kw == "authorizedkeyscommand" && val != "" && val != "none" {
		out = append(out, core.SignalSSHDAuthorizedKeysCommand)
	}
	// Any value but "no" lets ~/.ssh/environment through: "yes", or a pattern
	// list such as "LD_*".
	if kw == "permituserenvironment" && val != "" && val != "no" {
		out = append(out, core.SignalSSHDPermitUserEnvironment)
	}
	if (kw == "setenv" || kw == "acceptenv") && mentionsDangerousEnv(value) {
		out = append(out, core.SignalSSHDEnvInjection)
	}
	return out
}

// dangerousEnvVars are environment variables whose value sshd should
// never let a client control: they turn a login into code execution
// (shell startup files) or library injection (the linker hooks).
var dangerousEnvVars = []string{
	"BASH_ENV", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
}

// mentionsDangerousEnv reports whether a SetEnv/AcceptEnv value references
// a dangerous variable. Case-sensitive (env var names are): a SetEnv
// "BASH_ENV=/x" or an AcceptEnv "LD_PRELOAD" both match. The bare "ENV"
// var is matched as a whole token to avoid firing on every "*_ENV" name.
func mentionsDangerousEnv(value string) bool {
	for _, v := range dangerousEnvVars {
		if strings.Contains(value, v) {
			return true
		}
	}
	for _, tok := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '='
	}) {
		if tok == "ENV" {
			return true
		}
		// AcceptEnv takes patterns: "*" or "LD_*" admit the same variables.
		if strings.ContainsAny(tok, "*?") {
			for _, v := range append([]string{"ENV"}, dangerousEnvVars...) {
				if ok, _ := path.Match(strings.Trim(tok, `"`), v); ok {
					return true
				}
			}
		}
	}
	return false
}
