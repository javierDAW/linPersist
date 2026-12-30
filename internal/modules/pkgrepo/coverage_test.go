package pkgrepo

import (
	"testing"

	"github.com/jarmidaw/linpersist/internal/core"
	"github.com/jarmidaw/linpersist/internal/testutil"
)

func TestPkgrepoSpellings(t *testing.T) {
	root := testutil.Tree(t, map[string]string{
		"etc/yum.repos.d/a.repo":             "[a]\ngpgcheck=False\n[b]\ngpgcheck=no\nenabled=false\n",
		"etc/apt/sources.list":               "deb [allow-insecure=yes] http://deb.debian.org/debian x main\n",
		"etc/apt/sources.list.d/a.sources":   "Types: deb\r\nURIs: http://deb.debian.org/debian\r\nTrusted: true\r\n\r\nTypes: deb\r\nURIs: http://evil.example/x\r\n",
		"etc/apt/sources.list.d/off.sources": "Enabled: no\nTypes: deb\nURIs: http://evil.example/x\n",
	})
	recs := testutil.Collect(t, New(Options{Root: root}))
	for _, l := range []string{"/etc/yum.repos.d/a.repo", "/etc/apt/sources.list"} {
		if r := testutil.One(t, recs, l); !testutil.Has(r, core.SignalRepoGpgcheckDisabled) {
			t.Errorf("%s: %v", l, r.Signals)
		}
	}
	if n := len(testutil.Find(recs, "/etc/apt/sources.list.d/a.sources")); n != 2 {
		t.Errorf("CRLF stanzas: %d records, want 2", n)
	}
	if n := len(testutil.Find(recs, "/etc/apt/sources.list.d/off.sources")); n != 0 {
		t.Error("disabled stanza reported")
	}
}
