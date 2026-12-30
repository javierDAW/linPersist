package main

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"

	"github.com/jarmidaw/linpersist/internal/core"
)

//go:embed assets/style.css
var cssBlob string

//go:embed assets/ui.js
var jsBlob string

//go:embed report.tmpl
var tmplBlob string

// warningSignals are signals the analyst should see at a glance as
// "interesting", not necessarily verdicts. The pill rendering switches
// from accent (informational) to warn (red-orange) for these. Keys are
// sourced from core.Signal* constants so a typo or rename fails at
// compile time rather than silently demoting a warning back to accent.
var warningSignals = map[string]struct{}{
	core.SignalExecTargetOrphan:            {},
	core.SignalInterpreterInTmp:            {},
	core.SignalWorldWritable:               {},
	core.SignalNonPackagePath:              {},
	core.SignalSystemdExternalUnitSymlink:  {},
	core.SignalSystemdInstallAliasExternal: {},
	core.SignalSysvExternalInitSymlink:     {},
	core.SignalUdevRunDirective:            {},
	core.SignalKmodInstallDirective:        {},
	core.SignalSSHForcedCommand:            {},
	core.SignalSudoersNoPasswd:             {},
	core.SignalSudoersAllCommands:          {},
	core.SignalSSHDPermitRootLoginYes:      {},
	core.SignalPasswdUIDZero:               {},
	core.SignalPasswdNoPassword:            {},
	core.SignalLDPreloadSet:                {},
	core.SignalShellIndirect:               {},
	core.SignalNonRootOwner:                {},
	core.SignalPackageFileTampered:         {},
	core.SignalFetchPipedToInterpreter:     {},
	core.SignalReverseShellSocketIdiom:     {},
	core.SignalInterpreterRunsOrphanScript: {},
	core.SignalSudoersAuthenticateDisabled: {},
	core.SignalSystemdEnvInjection:         {},
	core.SignalTmpfilesWritesPersistence:   {},
	core.SignalTmpfilesCreatesUnderTmp:     {},
	core.SignalSysusersUIDZero:             {},
	core.SignalTrapCommandInTmp:            {},
	core.SignalImmutableFlag:               {},
	core.SignalMountShadowsPath:            {},
	core.SignalPersistenceDirMounted:       {},
	core.SignalProcPidMounted:              {},
	core.SignalOversizedUnparsed:           {},
	core.SignalSSHKeyServiceAccount:        {},
	core.SignalSSHKeyRelocated:             {},
	core.SignalFileCapPrivileged:           {},
}

// commaInt formats an integer with thousands separators.
func commaInt(n int) string {
	s := strconv.Itoa(n)
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	var b strings.Builder
	for i, ch := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(ch)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// histMax returns the largest Count across buckets (used to scale bar
// heights). Returns 1 instead of 0 to avoid divide-by-zero.
func histMax(buckets []HistogramBucket) int {
	m := 1
	for _, b := range buckets {
		if b.Count > m {
			m = b.Count
		}
	}
	return m
}

// histPct converts a bucket count into a pixel height in the 0..160
// range. Empty buckets still render a 2-pixel ghost so the bar is
// visible.
func histPct(count, max int) int {
	if max <= 0 {
		return 2
	}
	const maxPx = 160
	const minPx = 2
	h := count * maxPx / max
	if h < minPx {
		return minPx
	}
	return h
}

// signalMax returns the largest Hosts value in a NamedCount slice. As
// before, never returns 0.
func signalMax(rows []NamedCount) int {
	m := 1
	for _, r := range rows {
		if r.Hosts > m {
			m = r.Hosts
		}
	}
	return m
}

// signalPct converts a host count into a percentage width for the
// signal bar.
func signalPct(hosts, max int) int {
	if max <= 0 {
		return 0
	}
	p := hosts * 100 / max
	if p < 1 {
		return 1
	}
	return p
}

func signalIsWarn(name string) bool {
	_, ok := warningSignals[name]
	return ok
}

// render writes the full HTML report to out.
func render(out io.Writer, report *Report, title string) error {
	funcs := template.FuncMap{
		"commaInt":     commaInt,
		"histMax":      histMax,
		"histPct":      histPct,
		"signalMax":    signalMax,
		"signalPct":    signalPct,
		"signalIsWarn": signalIsWarn,
		// ADR-0017 Q1 ladder partition: actionable (rung-1, co>0) vs
		// informational (rung-4, bare content-novelty, co==0).
		"q1Actionable": func(rows []SingletonRow) []SingletonRow {
			var o []SingletonRow
			for _, r := range rows {
				if r.CoIndicators > 0 {
					o = append(o, r)
				}
			}
			return o
		},
		"q1Info": func(rows []SingletonRow) []SingletonRow {
			var o []SingletonRow
			for _, r := range rows {
				if r.CoIndicators == 0 {
					o = append(o, r)
				}
			}
			return o
		},
	}
	t, err := template.New("report").Funcs(funcs).Parse(tmplBlob)
	if err != nil {
		return fmt.Errorf("parse template: %w", err)
	}
	data := struct {
		Title  string
		CSS    template.CSS
		JS     template.JS
		Report *Report
	}{
		Title:  title,
		CSS:    template.CSS(cssBlob),
		JS:     template.JS(jsBlob),
		Report: report,
	}
	return t.Execute(out, data)
}
