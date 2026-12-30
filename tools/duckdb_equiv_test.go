//go:build duckdb

// Package tools_test holds the optional Go↔SQL equivalence check. It is
// gated behind the `duckdb` build tag so the default `make all` stays
// hermetic (no DuckDB binary required). Run it explicitly with:
//
//	DUCKDB_BIN=/path/to/duckdb go test -tags=duckdb ./tools/...
//
// The check loads a small synthetic NDJSON fixture, runs each of the
// twelve Q1..Q12 blocks in tools/stack_demo.sql through DuckDB, runs
// the Go equivalents in cmd/linpersist-report/stats.go on the same
// records, and asserts the row counts match. Exact row-by-row diffing
// is intentionally out of scope here — small differences in tiebreaker
// ordering or formatting are caught by the cmd/linpersist-report
// golden test; this check pins the higher-level invariant that the SQL
// reference set and the Go implementation are surfacing the same
// number of rows on the same input.
package tools_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jarmidaw/linpersist/internal/core"
)

// duckdbBin returns the DuckDB CLI path, preferring $DUCKDB_BIN over
// `duckdb` in $PATH. Returns "" (and the caller t.Skip's) when neither
// is available, so a developer machine without DuckDB still passes
// `go test -tags=duckdb` cleanly.
func duckdbBin(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("DUCKDB_BIN"); env != "" {
		if _, err := os.Stat(env); err == nil {
			return env
		}
		t.Skipf("DUCKDB_BIN=%q does not exist", env)
	}
	bin, err := exec.LookPath("duckdb")
	if err != nil {
		t.Skip("duckdb not in PATH (set DUCKDB_BIN to a CLI binary to run this test)")
	}
	return bin
}

// TestGoSQLEquivalence_RowCounts is the canonical equivalence smoke.
// On a fixture deliberately small enough to inspect by eye (~12
// records), every Q1..Q12 must produce the same row count in Go and
// SQL. The fixture is constructed so that at least one Q surfaces a
// non-zero row count, otherwise the test would degenerate into 12 ×
// "0 == 0" assertions and mask real drift.
func TestGoSQLEquivalence_RowCounts(t *testing.T) {
	bin := duckdbBin(t)

	// The snap-packaged DuckDB CLI is confined and cannot read /tmp
	// (the default t.TempDir() location); stage the fixture in $CWD so
	// both the snap and a system-installed duckdb can find it. Cleanup
	// happens via t.Cleanup.
	ndjsonPath := "duckdb_equiv_fixture.ndjson"
	if err := writeFixture(ndjsonPath); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(ndjsonPath) })

	// Locate the SQL reference set relative to this test file's
	// directory. The test runs from tools/, so stack_demo.sql is a
	// sibling.
	sqlPath := "stack_demo.sql"
	sqlRaw, err := os.ReadFile(sqlPath)
	if err != nil {
		t.Fatalf("read %s: %v", sqlPath, err)
	}
	blocks := splitSQLBlocks(string(sqlRaw))
	if len(blocks) < 12 {
		t.Fatalf("expected at least 12 SQL blocks in %s, got %d", sqlPath, len(blocks))
	}

	// SQL preamble shared by every query: load the NDJSON into table r.
	preamble := fmt.Sprintf("CREATE TABLE r AS SELECT * FROM read_ndjson_auto('%s', ignore_errors=true);\n",
		ndjsonPath)

	// Pre-build the report binary once and reuse it across subtests.
	reportBin := buildReportBinary(t)

	for i, block := range blocks[:12] {
		i, block := i, block
		t.Run(fmt.Sprintf("Q%d", i+1), func(t *testing.T) {
			sqlRows, err := runDuckDBCount(bin, preamble+block)
			if err != nil {
				t.Fatalf("duckdb Q%d: %v", i+1, err)
			}
			goRows := goRowCount(t, reportBin, ndjsonPath, i+1)
			if sqlRows != goRows {
				t.Errorf("Q%d unexpected row count drift: sql=%d go=%d", i+1, sqlRows, goRows)
			}
		})
	}
}

// splitSQLBlocks splits stack_demo.sql by the canonical separator. The
// trailing separators of empty blocks are dropped.
//
// Only a line that is exactly the separator counts. Splitting on the bare
// text also matched its mention in the file's header comment, which shifted
// every block by one: the gate compared SQL Q(n-1) with Go Qn, and the
// mismatches were recorded as a drift baseline.
func splitSQLBlocks(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if strings.TrimSpace(cur.String()) != "" {
			out = append(out, cur.String())
		}
		cur.Reset()
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "--- query separator ---" {
			flush()
			continue
		}
		cur.WriteString(line + "\n")
	}
	flush()
	return out
}

// runDuckDBCount executes a full DuckDB script (preamble + one query
// block) and returns the row count of the trailing SELECT by counting
// non-blank output lines. -noheader -csv keeps the format predictable;
// counting lines avoids wrapping the inner query in a subquery, which
// fails for blocks that use ORDER BY at the top level.
func runDuckDBCount(bin, script string) (int, error) {
	cmd := exec.Command(bin, "-noheader", "-csv", ":memory:")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("%v: %s", err, out)
	}
	count := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		count++
	}
	return count, nil
}

// buildReportBinary compiles cmd/linpersist-report into the parent
// test's tempdir (so it survives across subtests) and returns the
// path. $LINPERSIST_REPORT_BIN short-circuits the build when set.
func buildReportBinary(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("LINPERSIST_REPORT_BIN"); env != "" {
		return env
	}
	built := filepath.Join(t.TempDir(), "linpersist-report")
	out, err := exec.Command("go", "build",
		"-trimpath", "-buildvcs=false",
		"-tags=osusergo,netgo",
		"-o", built, "../cmd/linpersist-report").CombinedOutput()
	if err != nil {
		t.Fatalf("build linpersist-report: %v: %s", err, out)
	}
	return built
}

// goRowCount runs the cmd/linpersist-report binary in text mode and
// extracts the row count from the "Qn · ... (NN)" header.
func goRowCount(t *testing.T, bin, ndjsonPath string, qN int) int {
	t.Helper()
	cmd := exec.Command(bin, "-i", ndjsonPath, "-format", "text", "-color=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("linpersist-report -i %s: %v: %s", ndjsonPath, err, out)
	}
	return countQHeader(string(out), qN)
}

// countQHeader returns the integer N inside the "Qk · ... (N…)" header
// for the requested qN. Returns -1 if the header is not found.
//
// Q10 renders its count as "(N hosts)" — strip a trailing " hosts"
// suffix before parsing so the integer extraction is uniform across
// all twelve queries.
func countQHeader(text string, qN int) int {
	prefix := fmt.Sprintf("Q%d ·", qN)
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), prefix) {
			continue
		}
		open := strings.LastIndex(line, "(")
		close := strings.LastIndex(line, ")")
		if open < 0 || close < 0 || close <= open {
			continue
		}
		inside := strings.TrimSpace(line[open+1 : close])
		// Q10's header is "(N hosts)", others are "(N)".
		inside = strings.TrimSuffix(inside, " hosts")
		n, err := strconv.Atoi(inside)
		if err != nil {
			continue
		}
		return n
	}
	return -1
}

// writeFixture emits ~15 synthetic records that exercise the key
// codepaths of Q1, Q2, Q4, Q7, Q8, Q11, Q12. Field set is the minimum
// the SQL queries read.
func writeFixture(path string) error {
	now := time.Date(2026, 5, 22, 11, 0, 0, 0, time.UTC)
	recent := now.Add(-2 * 24 * time.Hour)

	mk := func(host, osID, module, siteClass, locus, content, exec string, signals []string) core.Record {
		size := int64(len(content))
		uid := uint32(0)
		return core.Record{
			SchemaV: core.SchemaVersion,
			HostID:  host,
			// Hostname is normally opt-in (ADR-0006); we set it here so
			// the SQL `coalesce(host_meta.hostname, host_id)` expression
			// binds against a known field. Tags is set so DuckDB's
			// struct binder sees it for Q3/Q4. ExecTargetSHA256 mirrors
			// ContentSHA256 to satisfy Q6/Q7.
			HostMeta: core.HostMeta{
				Hostname: host, HostnameHash: host, OSID: osID,
				Tags: []string{"env=test"},
			},
			CollectedAt:       now,
			AgentVersion:      "duckdb-test",
			Module:            module,
			SiteClass:         siteClass,
			Locus:             locus,
			MITRE:             []string{"T1053.003"},
			ContentSHA256:     content + "-raw",
			ContentNormSHA256: content,
			ContentSnippet:    content,
			ExecTarget:        exec,
			ExecTargetSHA256:  content + "-exec",
			MTime:             &recent,
			Size:              &size,
			OwnerUID:          &uid,
			Signals:           signals,
		}
	}

	recs := []core.Record{
		// Q1 singleton: only h1 has this content_norm.
		mk("h1", "ubuntu", "cron", "cron.d", "/etc/cron.d/x", "norm-a", "/tmp/x.sh",
			[]string{core.SignalExecTargetOrphan, core.SignalInterpreterInTmp}),
		// Common baseline shared by h2 and h3 — NOT a Q1 singleton.
		mk("h2", "ubuntu", "cron", "cron.d", "/etc/cron.d/sync", "norm-b", "/usr/local/bin/sync", nil),
		mk("h3", "ubuntu", "cron", "cron.d", "/etc/cron.d/sync", "norm-b", "/usr/local/bin/sync", nil),
		// Q4 implant fingerprint: same content_norm across two hosts on same locus.
		mk("h4", "rhel", "systemd", "systemd.unit", "/etc/systemd/system/beacon", "norm-c", "/tmp/payload.sh",
			[]string{core.SignalExecTargetOrphan, core.SignalNonPackagePath, core.SignalInterpreterInTmp}),
		mk("h5", "rhel", "systemd", "systemd.unit", "/etc/systemd/system/beacon", "norm-c", "/tmp/payload.sh",
			[]string{core.SignalExecTargetOrphan, core.SignalNonPackagePath, core.SignalInterpreterInTmp}),
		// Q11 orphan outside tmp.
		mk("h6", "debian", "systemd", "systemd.unit", "/etc/systemd/system/missing", "norm-d", "/opt/nope/agent",
			[]string{core.SignalExecTargetOrphan, core.SignalNonPackagePath}),
		// Q8/Q10 recent-mtime baseline: every host gets one recent record.
		mk("h1", "ubuntu", "passwd", "passwd.users", "/etc/passwd", "norm-pw", "",
			[]string{core.SignalRecentMtime7d}),
		mk("h2", "ubuntu", "passwd", "passwd.users", "/etc/passwd", "norm-pw", "",
			[]string{core.SignalRecentMtime7d}),
		// Q12 basename cluster across modules on h5.
		mk("h5", "rhel", "profile", "profile.d", "/etc/profile.d/sync.sh", "norm-e", "/usr/local/bin/sync", nil),
		mk("h5", "rhel", "cron", "cron.daily", "/etc/cron.daily/sync", "norm-f", "/usr/local/bin/sync", nil),
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	for _, r := range recs {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := w.Write(raw); err != nil {
			return err
		}
		if _, err := w.WriteString("\n"); err != nil {
			return err
		}
	}
	return nil
}

// Compile-time guard: this file must reference at least one symbol
// from `errors` and `bufio` to avoid unused-import errors in the rare
// case the build tag was set but the test was elided by the runner.
var (
	_ = errors.New
	_ = bufio.NewWriter
)
