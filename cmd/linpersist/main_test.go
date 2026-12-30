package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--help"}, exitOK},
		{[]string{"--version"}, exitOK},
		{[]string{"--no-such-flag"}, exitUsage},
		{[]string{"stray", "--output", "/dev/null"}, exitUsage},
		{[]string{"--output", "/no/such/dir/out"}, exitFailure},
	} {
		var out, errb bytes.Buffer
		if got := run(tc.args, &out, &errb); got != tc.want {
			t.Errorf("run(%q) = %d, want %d (stderr: %s)", tc.args, got, tc.want, errb.String())
		}
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

// Truncated evidence must never exit 0: the fleet runner only looks at the
// exit code.
func TestRunReportsWriteFailure(t *testing.T) {
	var errb bytes.Buffer
	got := run([]string{"--no-provenance", "--no-live-process"}, fullDisk{}, &errb)
	if got != exitFailure {
		t.Fatalf("exit = %d, want %d", got, exitFailure)
	}
	if !strings.Contains(errb.String(), "no space left") {
		t.Errorf("stderr does not explain the failure: %s", errb.String())
	}
}
