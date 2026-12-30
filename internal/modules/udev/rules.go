package udev

import (
	"regexp"
	"strings"

	"github.com/jarmidaw/linpersist/internal/core"
)

// parseRules walks the raw bytes of a udev *.rules file and returns
// one logical rule per surviving entry:
//
//   - backslash line continuations are joined (the `\` and `\n` are
//     replaced by a single space, matching udev's own behavior);
//   - lines whose first non-whitespace character is `#` are dropped
//     (full-line comments only -- `#` inside a quoted value is
//     content);
//   - blank lines are dropped.
//
// Each surviving logical line is one rule.
func parseRules(raw []byte) []string {
	sc := core.NewLineScanner(raw)
	var physical []string
	for sc.Scan() {
		physical = append(physical, sc.Text())
	}
	var logical []string
	i := 0
	for i < len(physical) {
		text := physical[i]
		for {
			trimmed := strings.TrimRight(text, " \t")
			if !strings.HasSuffix(trimmed, "\\") {
				break
			}
			if i+1 >= len(physical) {
				text = trimmed[:len(trimmed)-1]
				break
			}
			// udev joins continuations with a single space.
			text = trimmed[:len(trimmed)-1] + " "
			i++
			text += strings.TrimLeft(physical[i], " \t")
		}
		t := strings.TrimSpace(text)
		if t == "" || strings.HasPrefix(t, "#") {
			i++
			continue
		}
		logical = append(logical, t)
		i++
	}
	return logical
}

// normalizeRule returns the canonical form of one rule line:
//
//   - leading and trailing whitespace are trimmed;
//   - runs of whitespace OUTSIDE quoted strings are collapsed to a
//     single space;
//   - spacing around `,` outside quoted strings is normalized to
//     `, ` (comma immediately followed by one space);
//   - whitespace INSIDE quoted strings is preserved verbatim;
//   - key-op-value triples retain source order.
//
// The function is idempotent.
func normalizeRule(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(line))

	inQuote := false
	pendingWS := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote {
			b.WriteByte(c)
			if c == '"' && (i == 0 || line[i-1] != '\\') {
				inQuote = false
			}
			continue
		}
		switch {
		case c == '"':
			if pendingWS {
				if b.Len() > 0 && b.String()[b.Len()-1] != ',' && b.String()[b.Len()-1] != ' ' {
					b.WriteByte(' ')
				}
				pendingWS = false
			}
			b.WriteByte(c)
			inQuote = true
		case c == ' ' || c == '\t':
			pendingWS = true
		case c == ',':
			// Drop any pending whitespace before the comma, then
			// emit the comma followed by a single space.
			pendingWS = false
			b.WriteByte(',')
			// If next non-whitespace is not end-of-line, follow with
			// a single space.
			j := i + 1
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if j < len(line) {
				b.WriteByte(' ')
			}
			i = j - 1
		default:
			if pendingWS {
				if b.Len() > 0 {
					last := b.String()[b.Len()-1]
					if last != ' ' && last != ',' {
						b.WriteByte(' ')
					}
				}
				pendingWS = false
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ruleKeyRe matches one KEY{attr}<op>"value" element of a canonical rule.
// The value may hold escaped quotes.
var ruleKeyRe = regexp.MustCompile(`(?i)(?:^|[,\s])(RUN|PROGRAM|IMPORT)(?:\{([^}]*)\})?\s*(==|!=|\+=|:=|=)\s*e?"((?:[^"\\]|\\.)*)"`)

// ruleCommands returns every command line a rule makes udev execute, in
// order: RUN and RUN{program}, PROGRAM (which runs with "==" as well as "="),
// and IMPORT{program}. RUN{builtin} names an internal udev function, not a
// program. hasRun covers RUN; hasProgram covers PROGRAM and IMPORT{program}.
func ruleCommands(canon string) (cmds []string, hasRun, hasProgram bool) {
	for _, m := range ruleKeyRe.FindAllStringSubmatch(canon, -1) {
		key, attr, op := strings.ToUpper(m[1]), strings.ToLower(m[2]), m[3]
		val := strings.ReplaceAll(m[4], `\"`, `"`)
		switch {
		case key == "RUN" && op != "==" && op != "!=":
			hasRun = true
			if attr == "builtin" {
				continue
			}
		case key == "PROGRAM", key == "IMPORT" && attr == "program":
			hasProgram = true
		default:
			continue
		}
		if strings.TrimSpace(val) != "" {
			cmds = append(cmds, val)
		}
	}
	return cmds, hasRun, hasProgram
}

// Normalize returns the canonical form of an entire udev rules file:
// the concatenation of normalized rules (one per logical line) joined
// by '\n'. Used by tests that assert the file-level canonical form
// even though the module emits per-rule records.
func Normalize(raw []byte) []byte {
	rules := parseRules(raw)
	if len(rules) == 0 {
		return nil
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range rules {
		b.WriteString(normalizeRule(r))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
