// Command linpersist collects Linux persistence artifacts and emits
// them as NDJSON records suitable for downstream frequency stacking.
//
// The agent is read-only on the target host. It never writes to the
// host filesystem except for the file passed to --output (if any).
// Output otherwise goes to stdout, one JSON object per line.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/modset"
)

// version and commit are stamped at link time via -ldflags.
// See Makefile: -X main.version=... -X main.commit=...
var (
	version = "dev"
	commit  = "unknown"
)

// tagsFlag accumulates --tag key=value arguments. Each Set call
// validates the input via core.ParseTag and appends the canonical
// form; final canonicalization (sort + dedup) happens after Parse
// returns so callers see deterministic output regardless of CLI
// order. See ADR-0015 for the validation contract.
type tagsFlag struct {
	values []string
}

func (t *tagsFlag) String() string {
	if t == nil || len(t.values) == 0 {
		return ""
	}
	return strings.Join(t.values, ",")
}

func (t *tagsFlag) Set(raw string) error {
	canon, err := core.ParseTag(raw)
	if err != nil {
		return err
	}
	t.values = append(t.values, canon)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Exit codes. Partial collection (a module failed or timed out) is exit 0 on
// purpose: the NDJSON is usable and carries an agent.collection record per
// failed module. Output that could not be written, or a run cut short by a
// signal, is NOT usable evidence and must not look like success.
const (
	exitOK          = 0
	exitFailure     = 1
	exitUsage       = 2
	exitInterrupted = 130
)

// payloadHashCap bounds how much of a /tmp payload the sink will hash.
const payloadHashCap = 64 << 20

func run(args []string, stdout, stderr io.Writer) (code int) {
	fs := flag.NewFlagSet("linpersist", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: linpersist [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	var (
		outputPath         = fs.String("output", "", "Write NDJSON to this file instead of stdout")
		includeHostname    = fs.Bool("include-hostname", false, "Include plaintext hostname in host_meta (default: hash only)")
		moduleTimeout      = fs.Duration("module-timeout", core.DefaultModuleTimeout, "Per-module deadline")
		provenanceTimeout  = fs.Duration("provenance-timeout", core.DefaultProvenanceBuildTimeout, "Provenance map-build deadline (dpkg/rpm)")
		disableProvenance  = fs.Bool("no-provenance", false, "Skip package-manager provenance lookups (every exec_target reports as Unknown)")
		liveProcessTimeout = fs.Duration("live-process-timeout", core.DefaultProcLiveBuildTimeout, "/proc snapshot build deadline")
		disableLiveProcess = fs.Bool("no-live-process", false, "Skip /proc snapshot (no live_process_attached signal)")
		logLevel           = fs.String("log-level", "warn", "Log level: debug|info|warn|error")
		showVersion        = fs.Bool("version", false, "Print version and exit")
		showSelfSHA256     = fs.Bool("self-sha256", false, "Print sha256sum of the running binary to stdout and exit. Use for chain-of-custody: an operator can confirm the binary executing on the client matches the binary handed over.")
	)
	var tags tagsFlag
	fs.Var(&tags, "tag", "Repeatable host tag (key=value). See ADR-0015 for the format.")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		// flag.ContinueOnError has already printed the error.
		return exitUsage
	}
	if fs.NArg() > 0 {
		// The flag package stops at the first non-flag token, so a stray
		// word would silently disable every flag after it.
		fmt.Fprintf(stderr, "linpersist: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}

	if *showVersion {
		fmt.Fprintf(stdout, "linpersist %s (commit %s)\n", version, commit)
		return 0
	}

	if *showSelfSHA256 {
		return printSelfSHA256(stdout, stderr)
	}

	logger := newLogger(stderr, *logLevel)

	// The package database is most of the heap. A tighter GC lowers the
	// peak by about a fifth at no measurable cost in a run this short.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	// Resolve output sink: file or stdout. We open the output file
	// EARLY so a permission error surfaces before any host I/O.
	var out io.Writer = stdout
	if *outputPath != "" {
		f, err := os.OpenFile(*outputPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "linpersist: open --output: %v\n", err)
			return exitFailure
		}
		defer func() {
			// close(2) is where NFS and quota errors surface.
			if err := f.Close(); err != nil {
				fmt.Fprintf(stderr, "linpersist: close output: %v\n", err)
				code = exitFailure
			}
		}()
		out = f
	}

	emitter := core.NewNDJSONEmitter(out)
	defer func() {
		if err := emitter.Close(); err != nil {
			fmt.Fprintf(stderr, "linpersist: flush output: %v\n", err)
			code = exitFailure
		}
	}()

	hm, hostID, err := core.CollectHostMeta(*includeHostname)
	if err != nil {
		logger.Warn("hostmeta collection partial", "err", err)
	}
	hm.Tags = core.CanonicalizeTags(tags.values)

	ctx, cancel := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Build the provenance resolver and warm it up before any module
	// runs. Warmup has its own deadline so a slow dpkg or rpm build
	// never eats into a module budget. If --no-provenance is set, we
	// skip the resolver entirely and modules receive a NoopProvenance
	// that returns Unknown for every lookup.
	hm.ProvenanceRegime = core.RegimeDisabled
	var prov core.Provenance = core.NoopProvenance{}
	if !*disableProvenance {
		resolver := core.NewResolver(logger,
			core.WithProvenanceBuildTimeout(*provenanceTimeout))
		warmCtx, warmCancel := context.WithTimeout(ctx, *provenanceTimeout)
		resolver.Warmup(warmCtx)
		warmCancel()
		prov = resolver
		// Trust regime of the ownership oracle (owned-db-present / pkg-mgr-none
		// / build-error / timeout-degraded), so the backend can down-weight a
		// quiet Q7 or a non_package_path flood on a blind/degraded host.
		hm.ProvenanceRegime = resolver.Regime()
		// Record the detected package manager on host_meta so the backend /
		// analyst can tell an empty non-package result apart from a host
		// where the ownership oracle was simply unavailable. On an
		// unsupported distro (no dpkg/rpm/apk/pacman/portage) the
		// non_package_path / package_file_tampered discriminators are INERT
		// — warn loudly rather than fail silently.
		hm.PkgMgr = resolver.PackageManager().String()
		if resolver.PackageManager() == core.PkgMgrNone {
			logger.Warn("no supported package manager detected (dpkg/rpm/apk/pacman/portage); " +
				"non_package_path and package_file_tampered are inert on this host — " +
				"an empty Q7 result does NOT mean clean")
		}
	}

	// Build the /proc snapshot scanner and warm it up. Same lifecycle
	// pattern as provenance: bounded ctx separate from module budgets,
	// NoopLiveProcessSet when --no-live-process is set so the
	// live_process_attached signal is never emitted.
	var liveProcs core.LiveProcessSet = core.NoopLiveProcessSet{}
	if !*disableLiveProcess {
		scanner := core.NewProcLiveScanner(logger,
			core.WithProcLiveBuildTimeout(*liveProcessTimeout))
		warmCtx, warmCancel := context.WithTimeout(ctx, *liveProcessTimeout)
		scanner.Warmup(warmCtx)
		warmCancel()
		liveProcs = scanner
	}

	// Modules registered with the runner come from internal/modset,
	// which is the single source of truth shared with cmd/matrix-audit.
	// Adding a new module is one edit in modset/modset.go.
	runner := core.NewRunner(modset.All(prov, liveProcs)...)

	agentVersion := fmt.Sprintf("linpersist-%s", version)
	// Per-locus cache for the inode-flag ioctl: many records share one
	// locus (a crontab with N lines, an sshd_config with N directives),
	// so each file's chattr flags are queried at most once per run. The
	// runner serializes the sink, so a plain map needs no lock.
	inodeFlagCache := map[string][]string{}
	// Single-file bind/overlay mount targets, read once from
	// /proc/self/mountinfo. Tags any collected locus whose on-disk inode is
	// masked at runtime by a file-mount (the bind shadow). One read,
	// orthogonal to the /proc process snapshot, so always built.
	mountShadowSet := core.BuildMountShadowSet()
	var emitErr error
	sink := func(rec core.Record) {
		rec.SchemaV = core.SchemaVersion
		rec.HostID = hostID
		rec.HostMeta = hm
		rec.AgentVersion = agentVersion
		rec.AgentCommit = commit
		if rec.CollectedAt.IsZero() {
			rec.CollectedAt = time.Now().UTC()
		}
		// Central anti-timestomp signal. ctime cannot be back-dated by
		// touch -d / utimes(2), so recent_ctime_* is derived once here
		// for every module instead of being wired into 20+ baseSignals.
		rec.Signals = append(rec.Signals,
			core.RecentCtimeSignals(rec.CTime, rec.CollectedAt)...)
		// Tier-B behavioral grammars (ADR-0017), computed once centrally
		// over the UNTRUNCATED lifted command line — fetch/decode piped into
		// a shell, or a socket wired to a shell. Empty for non-exec records;
		// never reads the 256-byte ContentSnippet.
		rec.Signals = append(rec.Signals,
			core.ScanBehavioral(rec.FullExecLine)...)
		// A payload under a temp directory behind a wrapper, an interpreter
		// or a compound command, whatever the module lifted as exec_target.
		core.PromoteTmpPayload(&rec, prov, rec.CollectedAt, payloadHashCap)
		core.PromoteUnmanagedPayload(&rec, prov, nil, rec.CollectedAt, payloadHashCap)
		core.SettleVendorRecord(&rec, prov, nil)
		// Package-file integrity (dpkg). Type-asserted so the
		// NoopProvenance installed under --no-provenance simply skips
		// the check rather than forcing a method onto the small
		// Provenance interface every module would have to stub.
		if v, ok := prov.(interface {
			VerifyPath(string) core.PkgVerifyStatus
		}); ok && rec.Locus != "" {
			rec.Signals = append(rec.Signals,
				core.TamperSignal(v.VerifyPath(rec.Locus))...)
		}
		// Inode chattr flags (immutable/append-only) -- anti-remediation
		// enrichment, computed once per locus. Skips cleanly on any FS
		// that does not support the ioctl.
		if rec.Locus != "" {
			flags, ok := inodeFlagCache[rec.Locus]
			if !ok {
				flags = core.InodeFlagSignals(rec.Locus)
				inodeFlagCache[rec.Locus] = flags
			}
			rec.Signals = append(rec.Signals, flags...)
			rec.LocusLinkTarget = core.LinkTarget(rec.Locus)
			// Runtime bind/overlay shadow of this locus (advisory; the
			// agent hashed the mounted file; the one underneath is hidden).
			rec.Signals = append(rec.Signals,
				core.MountShadowSignals(rec.Locus, mountShadowSet)...)
		}
		rec.Signals = append(rec.Signals, core.OversizedSignals(rec)...)
		rec.Signals = core.DedupSignals(rec.Signals)
		if err := emitter.Emit(rec); err != nil {
			if emitErr == nil { // once: a full disk fails every later record too
				logger.Error("emit", "err", err)
				emitErr = err
			}
		}
	}

	if err := runner.Run(ctx, core.RunOptions{
		ModuleTimeout: *moduleTimeout,
		Logger:        logger,
	}, sink); err != nil {
		logger.Warn("run completed with module errors", "err", err)
	}

	switch {
	case emitErr != nil:
		fmt.Fprintf(stderr, "linpersist: output is incomplete: %v\n", emitErr)
		return exitFailure
	case ctx.Err() != nil:
		fmt.Fprintln(stderr, "linpersist: interrupted; output is incomplete")
		return exitInterrupted
	}
	return exitOK
}

// printSelfSHA256 streams the running binary into sha256 and prints
// the hex digest to stdout in `sha256sum`-compatible format. Used by
// operators in consultoría engagements to confirm the binary the
// client is about to run is byte-identical to the one shipped in the
// engagement kit.
//
// Output format example (so it can be piped into `sha256sum -c`):
//
//	d8e1...  /usr/local/bin/linpersist
func printSelfSHA256(stdout, stderr io.Writer) int {
	me, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "linpersist: os.Executable: %v\n", err)
		return 1
	}
	f, err := os.Open(me)
	if err != nil {
		fmt.Fprintf(stderr, "linpersist: open %s: %v\n", me, err)
		return 1
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		fmt.Fprintf(stderr, "linpersist: read %s: %v\n", me, err)
		return 1
	}
	fmt.Fprintf(stdout, "%x  %s\n", h.Sum(nil), me)
	return 0
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn", "":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelWarn
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl}))
}
