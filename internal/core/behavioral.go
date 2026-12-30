package core

import (
	"regexp"
	"strings"
)

// behavioral.go implements the Tier-B behavioral grammars (ADR-0017): a
// FROZEN, finite set of execution-control idioms lifted from the
// untruncated logical command line a persistence module collected
// (Record.FullExecLine). It is pure-Go string analysis — no execution, no
// network, no decoding of payload bodies (that is the scope §8.1 inline-
// code boundary, deliberately left to LFA).
//
// Design constraints baked in from the cross-disciplinary consensus:
//   - Match the FULL line, never the 256-byte ContentSnippet (a long
//     dropper's "| sh" tail can sit past the cap = free evasion).
//   - The discriminator is the SYNTACTIC GLUE (fetch/decode | interpreter,
//     socket -> shell), NEVER a bare verb (the bare-curl flood lesson).
//   - Adjacency in ONE command, not co-occurrence in a file: the pipe must
//     actually connect a source stage to an interpreter stage.
//   - Every reverse-shell arm REQUIRES a shell execution sink.
//
// ScanBehavioral is called once centrally from the emit sink; modules only
// populate Record.FullExecLine.

// rawShells is the interpreter set whose presence DOWNSTREAM of a fetch/
// decode pipe is an unconditional rung-1 promoter. Scripting interpreters
// (python/perl/ruby/php/node) are intentionally excluded in v1 — a cron
// `curl … | python3 parse.py` data pipeline is a real benign pattern, so
// that subset is left to a co-indicator + LFA.
var rawShells = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "ksh": {}, "zsh": {}, "ash": {},
	"mksh": {}, "rbash": {},
}

// pipeWrappers are leading commands stripped from a pipe stage before reading
// its argv0, so `| env sh`, `| xargs sh -c`, `| sudo -u root bash`,
// `| busybox sh` all resolve to the shell. (VAR=val assignments are stripped
// too.) The value lists the wrapper's options that consume the next token.
var pipeWrappers = map[string]string{
	"env": "uCS", "xargs": "nIPLdaEs", "sudo": "ughpCTUrtDR", "doas": "uC",
	"nohup": "", "setsid": "", "stdbuf": "ioe", "nice": "n", "ionice": "cnp",
	"timeout": "ks", "busybox": "", "exec": "a", "command": "", "builtin": "",
	"time": "", "chrt": "", "unbuffer": "",
}

// ScanBehavioral returns the Tier-B signals present in a lifted persistence
// command line. line MUST be the full, untruncated logical line. An empty
// line (non-exec record) yields nil.
func ScanBehavioral(line string) []string {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}
	// Scan the line AND the bodies of any `<shell> -c '<body>'` wrapper, so
	// a pipe hidden inside a quoted -c argument (sh -c 'curl … | sh') is
	// still seen. The quotes that hide it from the top-level pipe splitter
	// are exactly the wrapper's own quotes.
	//
	// A module may hand over a whole script body. Then every physical line
	// is a candidate as well: an apostrophe in a comment or a heredoc must
	// not be able to "quote away" the lines that follow it.
	line = strings.ReplaceAll(line, "\\\n", " ")
	candidates := append([]string{line}, dashCBodies(line)...)
	if strings.Contains(line, "\n") {
		for _, l := range strings.Split(line, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || l[0] == '#' {
				continue
			}
			candidates = append(candidates, l)
			candidates = append(candidates, dashCBodies(l)...)
		}
	}
	var out []string
	for _, c := range candidates {
		if fetchPipedToInterpreter(c) {
			out = append(out, SignalFetchPipedToInterpreter)
			break
		}
	}
	for _, c := range candidates {
		if reverseShellSocketIdiom(c) {
			out = append(out, SignalReverseShellSocketIdiom)
			break
		}
	}
	return out
}

// dashCBodies returns the quoted argument bodies of `-c '<body>'` /
// `-c "<body>"` occurrences (one level), where the pipe/socket wiring of a
// `sh -c '…'` wrapper lives.
func dashCBodies(line string) []string {
	var bodies []string
	for {
		p := strings.Index(line, "-c ")
		if p < 0 {
			break
		}
		rest := strings.TrimLeft(line[p+3:], " ")
		if len(rest) > 0 && (rest[0] == '\'' || rest[0] == '"') {
			q := rest[0]
			if end := strings.IndexByte(rest[1:], q); end >= 0 {
				bodies = append(bodies, rest[1:1+end])
			}
		}
		line = line[p+3:]
	}
	return bodies
}

// --- fetch_piped_to_interpreter -----------------------------------------

func fetchPipedToInterpreter(line string) bool {
	// Process-substitution form: `bash <(curl …)`, `. <(wget …)`,
	// `source <(base64 -d …)`. The shell consumes the source's output.
	if procSubFetch(line) {
		return true
	}
	if cmdSubstFetch(line) {
		return true
	}
	for _, stages := range splitPipelines(line) {
		// A SOURCE stage upstream of a RAW-SHELL stage. Scan in order: once
		// a source is seen, any later raw-shell stage closes the pattern.
		srcSeen := false
		for _, st := range stages {
			if srcSeen && (stageIsRawShell(st) || stageIsScriptingInterpreterStdin(st)) {
				return true
			}
			if isSourceStage(st) {
				srcSeen = true
			}
		}
	}
	return false
}

// cmdSubstRe matches a command substitution (or here-string over one) whose
// OUTPUT is executed: `<shell> -c "$(…`, `eval "$(…`, `<shell> <<< "$(…`,
// and the backtick spellings. The substitution's first command is captured.
var cmdSubstRe = regexp.MustCompile(
	"(?:(?:^|[\\s;&|('\"/])(?:ba|da|z|k|a|mk)?sh\\s+(?:-\\w+\\s+)*(?:-\\w*c\\s*|<<<\\s*)|(?:^|[\\s;&|('\"])eval\\s+)" +
		"[\"']?(?:\\$\\(|`)([^)`]*)")

// cmdSubstFetch matches `bash -c "$(curl …)"`, `eval "$(wget -qO- …)"` and
// `sh <<< "$(base64 -d …)"`. Capturing a download into a variable or an
// argument (`IP=$(curl …)`) does not match: its output is data.
func cmdSubstFetch(line string) bool {
	for _, m := range cmdSubstRe.FindAllStringSubmatch(line, -1) {
		for _, stages := range splitPipelines(m[1]) {
			for _, st := range stages {
				if isSourceStage(st) {
					return true
				}
			}
		}
	}
	return false
}

// isSourceStage reports whether a pipe stage emits attacker-controlled
// bytes to stdout: a downloader-to-stdout or a decoder. The source verb is
// matched ANYWHERE in the stage (a cron schedule/user prefix or a
// systemd-run/setsid wrapper sits to its left), and the flags are
// evaluated over the whole stage's argv. A downloader that writes to a FILE
// (-o/-O/--output) is NOT a source (it re-enters Tier A via the dropped
// file's tmp/orphan tells).
func isSourceStage(stage string) bool {
	argv := tokenize(stage)
	if len(argv) == 0 {
		return false
	}
	for _, tok := range argv {
		switch base(tok) {
		case "curl", "fetch", "lwp-request", "GET":
			if !hasOutputToFile(argv) {
				return true
			}
		case "wget":
			if wgetToStdout(argv) {
				return true
			}
		case "base64", "base32", "basenc":
			if hasAnyFlag(argv, "-d", "--decode", "-D", "-di", "-id") {
				return true
			}
		case "xxd":
			if hasAnyFlag(argv, "-r") {
				return true
			}
		case "uudecode", "gunzip", "zcat", "bunzip2", "xzcat", "zstdcat":
			return true
		case "gzip":
			if hasAnyFlag(argv, "-d", "-dc", "--decompress") {
				return true
			}
		case "openssl":
			if hasAnyFlag(argv, "-d") {
				return true
			}
		}
	}
	return false
}

func stageIsRawShell(stage string) bool {
	argv := stripWrappers(tokenize(strings.TrimLeft(stage, "({ \t")))
	if len(argv) == 0 {
		return false
	}
	_, ok := rawShells[strings.TrimRight(base(argv[0]), ");")]
	return ok
}

// scriptingInterps are language interpreters that, like a raw shell, execute
// a program read from stdin when given NO program source of their own.
var scriptingInterps = map[string]struct{}{
	"python": {}, "python2": {}, "python3": {},
	"perl": {}, "ruby": {}, "php": {}, "node": {}, "nodejs": {},
}

// stageIsScriptingInterpreterStdin reports whether the sink stage is a
// scripting interpreter invoked with NO program source other than stdin — so
// it will EXECUTE the piped (downloaded/decoded) bytes as code. This is the
// `curl … | sh` hazard for interpreters (`curl … | python3`, `… | perl`).
//
// Deliberately narrow to avoid the data-pipeline false positives that kept
// interpreters out of the v1 rawShells set: a script-file argument
// (`… | python3 parse.py`) or an inline-code / module flag
// (`… | python3 -c '…'`, `perl -e`, `php -r`, `python3 -m mod`) means the
// pipe is DATA, not the program — those are EXCLUDED. Only a bare interpreter
// (optionally `-` or innocuous flags like -u) consuming stdin as its program
// fires.
func stageIsScriptingInterpreterStdin(stage string) bool {
	argv := stripWrappers(tokenize(stage))
	if len(argv) == 0 {
		return false
	}
	name := base(argv[0])
	if _, ok := scriptingInterps[name]; !ok {
		name = strings.TrimRight(name, "0123456789.") // python3.11, php8.2
	}
	if _, ok := scriptingInterps[name]; !ok {
		return false
	}
	for _, a := range argv[1:] {
		switch a {
		case "-c", "-e", "-E", "-m", "-r", "--eval", "--exec", "-w":
			return false // program is the flag's argument; stdin is data
		}
		if a != "-" && !strings.HasPrefix(a, "-") {
			return false // positional script-file argument; stdin is data
		}
	}
	return true
}

// procSubFetch matches `<shell> <(<source> …)` and `. <(…)` / `source <(…)`.
func procSubFetch(line string) bool {
	idx := 0
	for {
		p := strings.Index(line[idx:], "<(")
		if p < 0 {
			return false
		}
		at := idx + p
		// command word immediately before "<(": last token before it.
		left := strings.TrimSpace(line[:at])
		lt := tokenize(left)
		if len(lt) > 0 {
			head := base(lt[len(lt)-1])
			_, isShell := rawShells[head]
			if isShell || head == "." || head == "source" {
				// inner first token must be a source.
				inner := line[at+2:]
				if c := strings.IndexByte(inner, ')'); c >= 0 {
					inner = inner[:c]
				}
				if isSourceStage(strings.TrimSpace(inner)) {
					return true
				}
			}
		}
		idx = at + 2
	}
}

// --- reverse_shell_socket_idiom -----------------------------------------

func reverseShellSocketIdiom(line string) bool {
	l := " " + strings.ToLower(line) + " "
	hasDevSock := strings.Contains(l, "/dev/tcp/") || strings.Contains(l, "/dev/udp/")
	pipelines := splitPipelines(l)

	// ARM A: /dev/tcp wired to a shell. Require a shell execution sink, not
	// bare presence (excludes `</dev/tcp/host/port` and `echo >/dev/tcp`
	// liveness/wait-for-it probes).
	if hasDevSock {
		interactive := strings.Contains(l, "bash -i") || strings.Contains(l, "sh -i") ||
			strings.Contains(l, "-i >&") || strings.Contains(l, "-i>&")
		redirToSock := strings.Contains(l, ">& /dev/tcp") || strings.Contains(l, ">&/dev/tcp") ||
			strings.Contains(l, "&> /dev/tcp") || strings.Contains(l, "&>/dev/tcp") ||
			strings.Contains(l, ">& /dev/udp") || strings.Contains(l, ">&/dev/udp")
		// exec N<>/dev/tcp … then an fd-shuffle feeding a shell (`<&`,`>&`,`|sh`)
		fdShuffleShell := strings.Contains(l, "<>") &&
			(strings.Contains(l, "|sh") || strings.Contains(l, "| sh") ||
				strings.Contains(l, "|bash") || strings.Contains(l, "| bash") ||
				strings.Contains(l, "0<&") || strings.Contains(l, "<&"))
		if interactive || redirToSock || fdShuffleShell || shellReadsSockRe.MatchString(l) {
			return true
		}
		// cat </dev/tcp/h/p | sh: the socket feeds a downstream shell.
		for _, stages := range pipelines {
			sock := false
			for _, st := range stages {
				if sock && stageIsRawShell(st) {
					return true
				}
				sock = sock || strings.Contains(st, "/dev/tcp/") || strings.Contains(st, "/dev/udp/")
			}
		}
	}

	// ARM B: nc/ncat/netcat with -e/-c/--exec naming a shell; socat
	// EXEC:/SYSTEM: naming a shell. Require the exec operand to BE a shell
	// (excludes `nc -z` port checks and socat relays / non-shell EXEC).
	for _, stages := range pipelines {
		for _, st := range stages {
			if ncExecsShell(st) {
				return true
			}
		}
	}
	if strings.Contains(l, "socat") && socatExecsShell(l) {
		return true
	}

	// ARM C: mkfifo/mknod back-pipe paired with nc and a shell.
	if (strings.Contains(l, "mkfifo") || (strings.Contains(l, "mknod") && strings.Contains(l, " p"))) &&
		(hasNCFamily(l) || strings.Contains(l, "s_client") || strings.Contains(l, "telnet ")) && namesShell(l) {
		return true
	}

	// ARM D: a scripting one-liner that opens a socket and hands it to a
	// shell (python pty.spawn / dup2, perl exec, php fsockopen, ruby
	// TCPSocket). Judged per physical line: a long program that happens to
	// use sockets in one place and a shell in another is not this idiom.
	if !strings.Contains(strings.TrimSpace(l), "\n") &&
		scriptSocketRe.MatchString(l) && scriptExecRe.MatchString(l) && namesShell(l) {
		return true
	}
	return false
}

// shellReadsSockRe matches a shell whose stdin is the socket:
// `bash </dev/tcp/h/p`, `sh -s 0</dev/udp/h/p`.
var shellReadsSockRe = regexp.MustCompile(`(?:^|[\s/;&|('"])(?:ba|da|z|k|a|mk)?sh\s+(?:-\w+\s+)*0?<\s*/dev/(?:tcp|udp)/`)

var (
	scriptSocketRe = regexp.MustCompile(`fsockopen\s*\(|tcpsocket|socket\.socket|socket\.create_connection|io::socket|\bsocket\s*\(|net\.(?:socket|connect|createconnection)`)
	scriptExecRe   = regexp.MustCompile(`dup2|pty\.spawn|subprocess|popen|os\.system|shell_exec|proc_open|child_process|\bexec\b|\bexecl?[vpe]*\s*\(|\bsystem\s*\(`)
)

func hasNCFamily(l string) bool {
	// Token-exact scan so "sync"/"func" never match, but "|nc " / ";nc " /
	// "/usr/bin/ncat" all do. Split the lowercased line on shell separators.
	for _, tok := range strings.FieldsFunc(l, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '|' || r == ';' || r == '&' || r == '\n'
	}) {
		switch base(tok) {
		case "nc", "ncat", "netcat":
			return true
		}
	}
	return false
}

// ncExecsShell: a stage that runs nc/ncat/netcat with an exec flag
// (-e/-c/--exec/--sh-exec, alone, clustered as in -lvpe, or attached as in
// -e/bin/sh) whose operand names a shell.
func ncExecsShell(stage string) bool {
	argv := tokenize(stage)
	nc := -1
	for i, a := range argv {
		switch base(a) {
		case "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd":
			nc = i
		}
		if nc >= 0 {
			break
		}
	}
	if nc < 0 {
		return false
	}
	args := argv[nc+1:]
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "--exec" || a == "--sh-exec":
			if namesShell(next) {
				return true
			}
		case strings.HasPrefix(a, "--exec=") || strings.HasPrefix(a, "--sh-exec="):
			if namesShell(a[strings.IndexByte(a, '=')+1:]) {
				return true
			}
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			if p := strings.IndexAny(a, "ec"); p > 0 {
				if operand := a[p+1:]; operand != "" && namesShell(operand) ||
					operand == "" && namesShell(next) {
					return true
				}
			}
		}
	}
	return false
}

// socatExecsShell: socat EXEC:/SYSTEM: whose operand names a shell.
func socatExecsShell(l string) bool {
	for _, kw := range []string{"exec:", "system:"} {
		p := strings.Index(l, kw)
		if p < 0 {
			continue
		}
		// look at the operand window after the keyword.
		end := p + len(kw) + 40
		if end > len(l) {
			end = len(l)
		}
		if namesShell(l[p:end]) {
			return true
		}
	}
	return false
}

// namesShell reports whether s names a shell binary. The match is on whole
// path components: "dashboard", "share" or "finish" do not name a shell.
func namesShell(s string) bool {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '_' || r == '-' || r == '.' || r == '/')
	}) {
		b := base(tok)
		if _, ok := rawShells[b]; ok || b == "busybox" {
			return true
		}
	}
	return false
}

// --- small shell-ish tokenizer (deliberately NOT a full shell parser) ---

// closingQuote returns the index in s of the quote that closes the one at
// s[i], or -1 when it is never closed (then it is a literal apostrophe).
func closingQuote(s string, i int) int {
	for j := i + 1; j < len(s); j++ {
		if s[j] == '\\' && s[i] == '"' {
			j++
			continue
		}
		if s[j] == s[i] {
			return j
		}
	}
	return -1
}

// splitPipelines splits a command line into its pipelines (separated by
// newline, ';', '&&', '||' or a background '&') and each pipeline into its
// '|' / '|&' stages. Separators inside quotes do not count. This is not a
// shell parser; pathological quoting is accepted as a miss.
func splitPipelines(line string) [][]string {
	var (
		out    [][]string
		stages []string
		start  int
	)
	endStage := func(i int) {
		if s := strings.TrimSpace(line[start:i]); s != "" {
			stages = append(stages, s)
		}
	}
	endPipeline := func(i int) {
		endStage(i)
		if len(stages) > 0 {
			out = append(out, stages)
			stages = nil
		}
	}
	lastSingle, lastDouble := strings.LastIndexByte(line, '\''), strings.LastIndexByte(line, '"')
	for i := 0; i < len(line); i++ {
		next := byte(0)
		if i+1 < len(line) {
			next = line[i+1]
		}
		switch c := line[i]; c {
		case '\\':
			i++
		case '\'', '"':
			// The LastIndex guard keeps this linear on unbalanced input.
			if c == '\'' && i >= lastSingle || c == '"' && i >= lastDouble {
				continue
			}
			if j := closingQuote(line, i); j > 0 {
				i = j
			}
		case '\n', ';':
			endPipeline(i)
			start = i + 1
		case '|':
			switch next {
			case '|':
				endPipeline(i)
				i++
			case '&':
				endStage(i)
				i++
			default:
				endStage(i)
			}
			start = i + 1
		case '&':
			// `>&`, `<&` and `&>` are redirections, not separators.
			if next == '>' || i > 0 && (line[i-1] == '>' || line[i-1] == '<') {
				continue
			}
			endPipeline(i)
			if next == '&' {
				i++
			}
			start = i + 1
		}
	}
	if start < len(line) {
		endPipeline(len(line))
	} else {
		endPipeline(start)
	}
	return out
}

// SplitCommand splits a command line into words, honoring quotes. It is the
// tokenizer the behavioral grammar uses, exported so that modules resolve
// `ExecStart="/opt/x y" -d` the same way.
func SplitCommand(s string) []string { return tokenize(s) }

// tokenize splits a stage on whitespace, respecting quotes loosely.
func tokenize(stage string) []string {
	var toks []string
	var b strings.Builder
	var q byte
	flush := func() {
		if b.Len() > 0 {
			toks = append(toks, b.String())
			b.Reset()
		}
	}
	for i := 0; i < len(stage); i++ {
		c := stage[i]
		switch {
		case q == 0 && (c == '\'' || c == '"') && strings.IndexByte(stage[i+1:], c) < 0:
			b.WriteByte(c) // never closed: a literal apostrophe
		case q != 0:
			if c == q {
				q = 0
			} else {
				b.WriteByte(c)
			}
		case c == '\'' || c == '"':
			q = c
		case c == ' ' || c == '\t' || c == '\n':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return toks
}

// stripWrappers drops leading VAR=val assignments and wrapper commands so
// the returned argv begins at the real argv0. Stacked wrappers
// (`sudo env nice sh`) are unwound.
func stripWrappers(argv []string) []string {
	for len(argv) > 0 {
		t := argv[0]
		if isAssignment(t) {
			// Directive syntax (ExecStart=-/bin/sh, Exec=/usr/bin/x): the
			// value IS argv0.
			if strings.HasPrefix(t, "Exec") {
				v := strings.TrimLeft(t[strings.IndexByte(t, '=')+1:], "@-:+!|")
				argv = argv[1:]
				if v != "" {
					argv = append([]string{v}, argv...)
				}
				continue
			}
			argv = argv[1:] // VAR=val
			continue
		}
		valueOpts, ok := pipeWrappers[base(t)]
		if !ok {
			break
		}
		argv = argv[1:]
		// Skip the wrapper's own flags, their values (sudo -u root), and
		// its bare numeric/duration operand (timeout 5m, nice 10).
		for len(argv) > 0 {
			a := argv[0]
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				argv = argv[1:]
				if len(a) == 2 && strings.IndexByte(valueOpts, a[1]) >= 0 && len(argv) > 0 {
					argv = argv[1:]
				}
				continue
			}
			if isBareNumber(strings.TrimRight(a, "smhd")) {
				argv = argv[1:]
				continue
			}
			break
		}
	}
	return argv
}

// isAssignment reports whether tok is a shell VAR=value prefix.
func isAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func base(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func hasAnyFlag(argv []string, flags ...string) bool {
	for _, a := range argv {
		for _, f := range flags {
			if a == f {
				return true
			}
		}
	}
	return false
}

// curlValueOpts / wgetValueOpts are the short options that take a value, so
// a cluster such as -sSLo is read correctly ("o" takes the next token) and
// the "o" inside -Hfoo is not mistaken for -o.
const (
	curlValueOpts = "AbcCdDeEFhHKmoPQrtTuUwxXyYz"
	wgetValueOpts = "aABDeIilOoPQRtTUwX"
)

// optValues returns every value given to the short option `short` or the
// long option `long` in argv.
func optValues(argv []string, short byte, valueOpts, long string) []string {
	var out []string
	take := func(i int) {
		if i+1 < len(argv) {
			out = append(out, argv[i+1])
		}
	}
	for i, a := range argv {
		switch {
		case a == long:
			take(i)
		case strings.HasPrefix(a, long+"="):
			out = append(out, a[len(long)+1:])
		case strings.HasPrefix(a, "--") || !strings.HasPrefix(a, "-"):
		default:
			for j := 1; j < len(a); j++ {
				if strings.IndexByte(valueOpts, a[j]) < 0 {
					continue
				}
				if a[j] == short {
					if j+1 < len(a) {
						out = append(out, a[j+1:])
					} else {
						take(i)
					}
				}
				break
			}
		}
	}
	return out
}

func isStdoutName(s string) bool {
	return s == "-" || s == "/dev/stdout" || s == "/dev/fd/1" || s == "/proc/self/fd/1"
}

// hasOutputToFile reports a curl/fetch writing to a file (-o/-O/--output),
// which means it is NOT a downloader-to-stdout source. `-o -` is stdout.
func hasOutputToFile(argv []string) bool {
	for _, v := range optValues(argv, 'o', curlValueOpts, "--output") {
		if !isStdoutName(v) {
			return true
		}
	}
	for _, a := range argv {
		if a == "--remote-name" || a == "--remote-name-all" {
			return true
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			for j := 1; j < len(a); j++ {
				if a[j] == 'O' {
					return true
				}
				if strings.IndexByte(curlValueOpts, a[j]) >= 0 {
					break
				}
			}
		}
	}
	return false
}

// wgetToStdout reports wget directed to stdout (-O-, -qO-, -qO -,
// -O /dev/stdout, --output-document=-).
func wgetToStdout(argv []string) bool {
	for _, v := range optValues(argv, 'O', wgetValueOpts, "--output-document") {
		if isStdoutName(v) {
			return true
		}
	}
	return false
}

func isBareNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
