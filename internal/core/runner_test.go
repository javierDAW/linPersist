package core

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

type fakeModule struct {
	name    string
	collect func(context.Context, func(Record)) error
}

func (f fakeModule) Name() string          { return f.name }
func (f fakeModule) SiteClasses() []string { return []string{f.name} }
func (f fakeModule) Collect(ctx context.Context, emit func(Record)) error {
	return f.collect(ctx, emit)
}

// TestRunnerIsolatesFailures: panics, silent deadline overruns and modules
// that ignore cancellation must neither stop the others nor go unreported.
func TestRunnerIsolatesFailures(t *testing.T) {
	defer func(d time.Duration) { abandonGrace = d }(abandonGrace)
	abandonGrace = 20 * time.Millisecond
	release := make(chan struct{})
	lateDone := make(chan struct{})

	mods := []Module{
		fakeModule{"good", func(_ context.Context, emit func(Record)) error {
			emit(Record{Module: "good"})
			return nil
		}},
		fakeModule{"panics", func(context.Context, func(Record)) error { panic("boom") }},
		fakeModule{"cut_short", func(ctx context.Context, _ func(Record)) error {
			<-ctx.Done()
			return nil // the idiom most modules use
		}},
		fakeModule{"stuck", func(_ context.Context, emit func(Record)) error {
			<-release
			emit(Record{Module: "stuck", SiteClass: "late"})
			close(lateDone)
			return nil
		}},
	}
	codes := map[string]string{}
	good := false
	late := false
	err := NewRunner(mods...).Run(context.Background(), RunOptions{
		ModuleTimeout: 50 * time.Millisecond,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, func(r Record) {
		switch {
		case r.SiteClass == ModuleErrorSiteClass:
			codes[r.Module] = r.Errors[0].Code
		case r.Module == "good":
			good = true
		default:
			late = true
		}
	})
	close(release)
	<-lateDone
	if err == nil {
		t.Error("Run must report the failures")
	}
	if !good {
		t.Error("the healthy module's record was lost")
	}
	if late {
		t.Error("a record emitted after abandonment reached the sink")
	}
	for m, want := range map[string]string{"panics": "PANIC", "cut_short": "TIMEOUT", "stuck": "ABANDONED"} {
		if codes[m] != want {
			t.Errorf("%s: code %q, want %q", m, codes[m], want)
		}
	}
	if _, ok := codes["good"]; ok {
		t.Error("healthy module reported as failed")
	}
}
