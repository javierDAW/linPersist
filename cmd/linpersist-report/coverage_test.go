package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
)

func line(host, locus, content string, sigs ...string) core.Record {
	return core.Record{
		HostID: host, Module: "cron", SiteClass: "cron.d", Locus: locus,
		ContentNormSHA256: content, ContentSnippet: content, Signals: sigs,
	}
}

// One record per line means several records per identity. The diff must see
// the line added to a crontab, not only the last line of the file.
func TestDiffMatchesLinesWithinOneFile(t *testing.T) {
	prev := []core.Record{line("h", "/etc/crontab", "a"), line("h", "/etc/crontab", "b"), line("h", "/etc/crontab", "c"), line("h", "/x", "gone")}
	curr := []core.Record{line("h", "/etc/crontab", "evil"), line("h", "/etc/crontab", "a"), line("h", "/etc/crontab", "b2"), line("h", "/etc/crontab", "c")}
	ds := ComputeDiff(prev, curr)
	if ds.UnchangedCount != 2 || len(ds.Changed) != 1 || len(ds.Added) != 1 || len(ds.Removed) != 1 {
		t.Fatalf("unchanged=%d changed=%d added=%d removed=%d, want 2 1 1 1", ds.UnchangedCount, len(ds.Changed), len(ds.Added), len(ds.Removed))
	}
}

func TestDiffReportsStateChanges(t *testing.T) {
	prev, curr := line("h", "/f", "same", core.SignalRecentMtime7d), line("h", "/f", "same")
	if ds := ComputeDiff([]core.Record{prev}, []core.Record{curr}); ds.UnchangedCount != 1 {
		t.Errorf("a recency signal expiring is not a change: %+v", ds.Changed)
	}
	prev.ExecTargetSHA256, curr.ExecTargetSHA256 = "x", "y"
	curr.Signals = []string{core.SignalPackageFileTampered}
	ds := ComputeDiff([]core.Record{prev}, []core.Record{curr})
	want := []string{"exec_target content", "+package_file_tampered"}
	if len(ds.Changed) != 1 || !reflect.DeepEqual(ds.Changed[0].Reasons, want) {
		t.Fatalf("Changed = %+v, want reasons %v", ds.Changed, want)
	}
	for _, render := range []func(*strings.Builder) error{
		func(b *strings.Builder) error { return renderDiffText(b, ds, "t", false) },
		func(b *strings.Builder) error { return renderDiffHTML(b, ds, "t") },
	} {
		var b strings.Builder
		if err := render(&b); err != nil || !strings.Contains(b.String(), "package_file_tampered") {
			t.Errorf("reason not rendered (err=%v)", err)
		}
	}
}

// A failed module is reported, and is neither evidence nor coverage.
func TestCollectionFailuresAreSurfaced(t *testing.T) {
	fail := core.Record{
		HostID: "h2", Module: "pam", SiteClass: core.ModuleErrorSiteClass, Locus: "module:pam",
		Errors: []core.RecordError{{Field: "module", Code: "TIMEOUT", Msg: "deadline"}},
	}
	recs := []core.Record{line("h1", "/a", "a"), line("h2", "/a", "a"), fail}
	r := build(recs, nil, 0, "", 3)
	if r.Overview.TotalRecords != 2 || r.Overview.TotalModules != 1 {
		t.Errorf("failure record counted as evidence: %+v", r.Overview)
	}
	r.Overview.AbsentHosts = []string{"ghost-host"}
	d, _ := buildDossier(recs, "h2", nil, 0, "")
	for name, render := range map[string]func(*strings.Builder) error{
		"text":         func(b *strings.Builder) error { return renderText(b, r, "t", false) },
		"html":         func(b *strings.Builder) error { return render(b, r, "t") },
		"dossier text": func(b *strings.Builder) error { return renderHostText(b, d, "t", false) },
		"dossier html": func(b *strings.Builder) error { return renderHost(b, d, "t") },
	} {
		var b strings.Builder
		if err := render(&b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(b.String(), "TIMEOUT") {
			t.Errorf("%s does not mention the failed module", name)
		}
		if !strings.HasPrefix(name, "dossier") && !strings.Contains(b.String(), "ghost-host") {
			t.Errorf("%s does not mention the absent host", name)
		}
	}
}

func TestQ6InMidSizeFleet(t *testing.T) {
	var recs []core.Record
	for i := 0; i < 25; i++ {
		r := line(fmt.Sprintf("h%02d", i), "/a", "a")
		if i < 3 {
			r.ExecTargetSHA256, r.Signals = "worm", []string{core.SignalNonPackagePath}
		}
		recs = append(recs, r)
	}
	if got := computeQ6(recs); len(got) != 1 {
		t.Errorf("25 hosts, payload on 3: %d rows, want 1", len(got))
	}
}

func TestQ1RanksBySuspiciousRecord(t *testing.T) {
	got := computeQ1([]core.Record{line("h", "/clean", "a"), line("h", "/bad", "a", core.SignalNonPackagePath)})
	if len(got) != 1 || got[0].CoIndicators != 1 || got[0].SampleLocus != "/bad" {
		t.Errorf("Q1 = %+v, want the row ranked by /bad", got)
	}
}

func TestHostsSharingAHostnameStaySeparate(t *testing.T) {
	a, b, c := line("id-a", "/a", "a"), line("id-b", "/a", "b"), line("id-c", "/a", "c")
	a.HostMeta.Hostname, b.HostMeta.Hostname, c.HostMeta.Hostname = "localhost", "localhost", "web"
	recs := []core.Record{a, b, c}
	disambiguateHosts(recs)
	if hostKey(recs[0]) == hostKey(recs[1]) || hostKey(recs[2]) != "web" {
		t.Errorf("host keys: %q %q %q", hostKey(recs[0]), hostKey(recs[1]), hostKey(recs[2]))
	}
}

func TestLoadSkipsNonRecords(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.ndjson")
	body := `{"schema_v":99,"module":"cron","site_class":"cron.d"}` + "\n" + `{"summary":true}` + "\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := load(p)
	if err != nil || len(res.Records) != 1 || res.Skipped != 1 || res.NewerSchema != 1 {
		t.Errorf("load = %+v, %v", res, err)
	}
}
