// Command linpersist-report reads a directory (or single file) of
// linpersist NDJSON output and produces either a fleet-wide report
// (Q1..Q11) or a per-host dossier. Both modes emit HTML (default,
// self-contained, shareable) or text (terminal-friendly, jump-host
// friendly). See ADR-0008 for the dual-rendering policy and ADR-0012
// for the host-dossier mode.
//
// Usage:
//
//	# Fleet HTML report, default. Self-contained, openable in any browser:
//	linpersist-report -i fleet/ -o report.html
//
//	# Fleet terminal report, default ANSI coloring when stdout is a TTY:
//	linpersist-report -i fleet/ -format text
//
//	# Per-host dossier, HTML:
//	linpersist-report -i fleet/ --host r-web-alp-01 -o web-alp-01.html
//
//	# Per-host dossier, text:
//	linpersist-report -i fleet/ --host r-web-alp-01 -format text
//
//	# Pipe to less, no ANSI:
//	linpersist-report -i fleet/ -format text -color=false | less
//
//	# Both modes work against a single NDJSON file too:
//	linpersist-report -i lab-large/out/lab.ndjson > report.html
//
// Flags:
//
//	-i, -input    Path to a directory containing *.ndjson files OR a
//	              single .ndjson file. Required.
//	-o, -output   Path to write the report. Default stdout.
//	-format       Output format: "html" (default) or "text".
//	-host         If set, produce a per-host dossier for the named
//	              host (matched against host_meta.hostname or host_id)
//	              instead of the fleet report. One host per invocation;
//	              use a shell loop for multiple hosts.
//	-color        Force ANSI color on/off in text mode. Default
//	              "auto" (only when stdout is a TTY).
//	-title        Title shown in the report header. Default
//	              "linpersist report".
//	-version      Print version and exit.
//
// The fleet report covers a fleet of any size up to several tens of
// thousands of hosts. The dossier is single-host per invocation, so
// it scales with the number of records on that one host, not with
// fleet size. For larger fleets, use the DuckDB cookbook directly
// (tools/stack_demo.sql).
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jarmidaw/linpersist/internal/core"
)

// version and commit are stamped at link time, mirroring the agent.
var (
	version = "dev"
	commit  = "none"
)

func main() {
	var (
		input       string
		output      string
		format      string
		host        string
		diffPath    string
		colorM      string
		title       string
		showVer     bool
		peerFloor   int
		expectHosts string
	)
	flag.StringVar(&input, "i", "", "input: directory of *.ndjson files OR a single .ndjson file")
	flag.StringVar(&input, "input", "", "alias for -i")
	flag.StringVar(&output, "o", "", "output path (default stdout)")
	flag.StringVar(&output, "output", "", "alias for -o")
	flag.StringVar(&format, "format", "html", "output format: html | text")
	flag.StringVar(&host, "host", "", "if set, produce a per-host dossier for the named host (matched against hostname or host_id) instead of the fleet report")
	flag.StringVar(&diffPath, "diff", "", "if set, run in diff mode: -diff <prev-ndjson> -i <curr-ndjson>. Output annotates +/-/Δ between the two collections.")
	flag.StringVar(&colorM, "color", "auto", "ANSI color in text mode: auto | on | off")
	flag.StringVar(&title, "title", "linpersist report", "title shown in the report header")
	flag.BoolVar(&showVer, "version", false, "print version and exit")
	flag.IntVar(&peerFloor, "peer-floor", 3, "Q3 minimum peer-group size; rows surface only when their (os_id, tag_set) cohort has at least this many hosts. Default 3 reproduces the v0.3.1 behavior; lower it for sparse fleets (under-populated labs), raise it for over-tagged fleets where most peer-groups have 1-2 hosts.")
	flag.StringVar(&expectHosts, "expected-hosts", "", "roster file (one host per line: plaintext hostname, hostname_hash, or host_id; # comments allowed) to reconcile against collected NDJSON. Hosts in the roster that produced ZERO records are flagged as silently-absent agents — a crashed/never-ran agent otherwise reads as a clean host.")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "linpersist-report %s — turn linpersist NDJSON into a report.\n\n", version)
		fmt.Fprintln(os.Stderr, "Usage:")
		fmt.Fprintln(os.Stderr, "  linpersist-report -i <dir-or-file> [-o report.html]")
		fmt.Fprintln(os.Stderr, "  linpersist-report -i <dir-or-file> -format text")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Flags:")
		flag.PrintDefaults()
	}
	flag.Parse()

	if showVer {
		fmt.Printf("linpersist-report %s (commit %s)\n", version, commit)
		return
	}
	if input == "" {
		flag.Usage()
		os.Exit(2)
	}
	switch format {
	case "html", "text":
		// ok
	default:
		fmt.Fprintf(os.Stderr, "linpersist-report: unknown -format %q (want html|text)\n", format)
		os.Exit(2)
	}

	switch colorM {
	case "auto", "on", "off":
	case "true":
		colorM = "on"
	case "false":
		colorM = "off"
	default:
		fmt.Fprintf(os.Stderr, "linpersist-report: unknown -color %q (want auto|on|off)\n", colorM)
		os.Exit(2)
	}
	if peerFloor < 1 {
		fmt.Fprintln(os.Stderr, "linpersist-report: -peer-floor must be at least 1")
		os.Exit(2)
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "linpersist-report: unexpected argument %q\n", flag.Arg(0))
		os.Exit(2)
	}
	if diffPath != "" && host != "" {
		fmt.Fprintln(os.Stderr, "linpersist-report: -diff and -host are mutually exclusive")
		os.Exit(2)
	}

	res, err := load(input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "linpersist-report: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr,
		"linpersist-report: loaded %d records from %d file(s); %d malformed lines skipped\n",
		len(res.Records), len(res.Files), res.Skipped)
	if res.NewerSchema > 0 {
		fmt.Fprintf(os.Stderr,
			"linpersist-report: WARNING: %d record(s) use a schema_version newer than %d; upgrade linpersist-report\n",
			res.NewerSchema, core.SchemaVersion)
	}
	disambiguateHosts(res.Records)

	// Scale guard. The Go report holds the whole fleet in one in-RAM slice
	// and some queries are super-linear, so it does NOT scale to the "tens
	// of thousands" a columnar engine handles. Measured on a dev box:
	// ~1k hosts ≈ 3.2 GB RSS / ~4 min wall; 100 hosts ≈ 0.3 GB / ~10 s
	// (memory ~linear, wall-time super-linear). 10k would OOM a typical
	// analyst box. Past the ceiling, point the operator at the DuckDB path.
	if hc := distinctHosts(res.Records); hc >= 1000 {
		fmt.Fprintf(os.Stderr,
			"linpersist-report: WARNING: %d hosts is at/over the Go report's practical ceiling "+
				"(measured: ~1k hosts ≈ 3.2 GB RAM / ~4 min; ~100 hosts ≈ 0.3 GB / ~10 s — memory grows "+
				"~linearly, wall-time super-linearly, so ~10k would OOM a typical box). For fleets this size "+
				"use the DuckDB path: tools/ingest.sh %s\n", hc, input)
	}

	// Diff mode: load prev as the baseline and ComputeDiff against
	// res (curr). Renders a stand-alone diff summary; the regular
	// Q1..Q11 report is suppressed in this mode.
	if diffPath != "" {
		prevRes, perr := load(diffPath)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "linpersist-report: load prev: %v\n", perr)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr,
			"linpersist-report: prev: %d records from %d file(s); %d malformed lines skipped\n",
			len(prevRes.Records), len(prevRes.Files), prevRes.Skipped)
		disambiguateHosts(prevRes.Records)
		ds := ComputeDiff(prevRes.Records, res.Records)
		writeReport(output, append(prevRes.Files, res.Files...), func(out io.Writer) error {
			if format == "text" {
				return renderDiffText(out, ds, title, resolveColor(colorM, output))
			}
			return renderDiffHTML(out, ds, title)
		})
		return
	}

	agentVersion := pickAgentVersion(res.Records)

	// Dossier mode forks here. The fleet-wide compute pipeline is
	// skipped entirely when --host is set; the dossier reuses the
	// per-Q compute helpers from stats.go internally where they
	// apply, but the entry point and output shape are different.
	var (
		report  *Report
		dossier *HostDossier
	)
	if host != "" {
		d, candidates := buildDossier(res.Records, host, res.Files, res.Skipped, agentVersion)
		if d == nil {
			fmt.Fprintf(os.Stderr,
				"linpersist-report: host %q has no records in this dataset.\n", host)
			printHostCandidates(os.Stderr, candidates)
			os.Exit(1)
		}
		dossier = d
	} else {
		report = build(res.Records, res.Files, res.Skipped, agentVersion, peerFloor)
		// Roster reconciliation: flag expected hosts that produced zero
		// records (a crashed/never-ran agent is otherwise invisible).
		if expectHosts != "" {
			roster, rerr := loadRoster(expectHosts)
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "linpersist-report: --expected-hosts %s: %v\n", expectHosts, rerr)
				os.Exit(1)
			}
			report.Overview.AbsentHosts = reconcileRoster(res.Records, roster)
		}
	}

	writeReport(output, res.Files, func(out io.Writer) error {
		color := resolveColor(colorM, output)
		switch {
		case format == "text" && dossier != nil:
			return renderHostText(out, dossier, title, color)
		case format == "text":
			return renderText(out, report, title, color)
		case dossier != nil:
			return renderHost(out, dossier, title)
		}
		return render(out, report, title)
	})
}

// writeReport renders to output, or to stdout when it is empty, and exits
// on failure. A file is rendered in memory first, so an error never leaves
// half a report behind, and it may not replace one of the inputs: those are
// evidence.
func writeReport(output string, inputs []string, render func(io.Writer) error) {
	fail := func(err error) {
		fmt.Fprintf(os.Stderr, "linpersist-report: %v\n", err)
		os.Exit(1)
	}
	if output == "" {
		w := bufio.NewWriter(os.Stdout)
		if err := render(w); err != nil {
			fail(fmt.Errorf("render: %w", err))
		}
		if err := w.Flush(); err != nil {
			fail(err)
		}
		return
	}
	if oi, err := os.Stat(output); err == nil {
		for _, in := range inputs {
			if ii, err := os.Stat(in); err == nil && os.SameFile(oi, ii) {
				fail(fmt.Errorf("refusing to overwrite the input file %s", in))
			}
		}
	}
	var buf bytes.Buffer
	if err := render(&buf); err != nil {
		fail(fmt.Errorf("render: %w", err))
	}
	if err := os.WriteFile(output, buf.Bytes(), 0o600); err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "linpersist-report: wrote %s\n", output)
}

// printHostCandidates writes a friendly "did you mean?" listing to w.
// Caps the output at 20 entries plus a "... N more" tail so the
// stderr doesn't blow up on a multi-thousand-host fleet.
func printHostCandidates(w io.Writer, hosts []string) {
	const max = 20
	if len(hosts) == 0 {
		fmt.Fprintln(w, "linpersist-report: dataset contains no host identifiers")
		return
	}
	fmt.Fprintf(w, "linpersist-report: known hosts in this dataset (%d):\n", len(hosts))
	limit := len(hosts)
	if limit > max {
		limit = max
	}
	for _, h := range hosts[:limit] {
		fmt.Fprintf(w, "  %s\n", h)
	}
	if len(hosts) > max {
		fmt.Fprintf(w, "  ... and %d more\n", len(hosts)-max)
	}
}

// resolveColor decides whether the text renderer should emit ANSI
// escapes.
//   - "on"   -> always emit.
//   - "off"  -> never emit.
//   - "auto" -> emit only when stdout is a TTY AND no -o file was set.
//     Piping to a file via -o or via shell redirection produces a
//     clean text artefact suitable for ticket attachments.
func resolveColor(mode, output string) bool {
	switch mode {
	case "on":
		return true
	case "off":
		return false
	case "auto":
		if output != "" {
			return false
		}
		return isTTY(os.Stdout)
	default:
		return false
	}
}

// pickAgentVersion returns the agent_version string most commonly
// observed in the loaded records. Hosts running mismatched agent
// versions show up as multiple values; the report surfaces only the
// modal one in the header (the analyst can still query the data by
// agent_version directly if needed).
func pickAgentVersion(records []core.Record) string {
	counts := map[string]int{}
	for _, r := range records {
		if r.AgentVersion != "" {
			counts[r.AgentVersion]++
		}
	}
	var best string
	var bestN int
	for v, n := range counts {
		if n > bestN || n == bestN && v > best {
			best, bestN = v, n
		}
	}
	return best
}
