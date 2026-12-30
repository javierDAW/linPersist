package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

// DefaultModuleTimeout is the per-module deadline applied by the runner
// when the caller does not set one explicitly. Chosen empirically: most
// modules complete in tens of milliseconds; 30s leaves headroom for
// slow disks and large /home trees without letting a stuck module
// dominate total wall time on a fleet host.
const DefaultModuleTimeout = 30 * time.Second

// RunOptions controls a single Runner.Run invocation.
type RunOptions struct {
	// ModuleTimeout bounds the time each module may spend inside its
	// Collect call. Zero means DefaultModuleTimeout.
	ModuleTimeout time.Duration

	// Logger is the structured logger used for per-module
	// success/timeout/error events. Nil means slog.Default().
	Logger *slog.Logger
}

// Runner executes a set of modules concurrently and forwards every
// emitted Record to a single sink. The sink is invoked from multiple
// goroutines, but never by two at the same time.
type Runner struct {
	modules []Module
}

// NewRunner returns a Runner that will execute the given modules.
// The slice is captured by reference; the caller should not mutate it
// concurrently with Run.
func NewRunner(modules ...Module) *Runner {
	return &Runner{modules: modules}
}

// ModuleErrorSiteClass is the site_class of the record the runner emits when
// a module did not finish. It is not a persistence site: it carries no
// content hash, no exec_target and no signals, only errors[].
const ModuleErrorSiteClass = "agent.collection"

// abandonGrace is how long Run waits, past a module's deadline, for the
// module to notice the canceled context before giving up on it. A module
// stuck in an uninterruptible syscall (dead NFS mount) never notices.
var abandonGrace = 5 * time.Second

// Run executes every module in its own goroutine with a per-module
// timeout. The sink is invoked once per emitted Record, never
// concurrently. Run returns when every module has completed, failed,
// panicked, or been abandoned for ignoring its deadline.
//
// One bad module never sinks the whole collection: a panic is recovered
// and an unresponsive module is left behind (anything it emits later is
// dropped). Every such failure is logged, joined into the returned error,
// AND emitted as an agent.collection record, so the NDJSON itself says that
// the host's coverage is incomplete.
func (r *Runner) Run(ctx context.Context, opts RunOptions, sink func(Record)) error {
	if opts.ModuleTimeout <= 0 {
		opts.ModuleTimeout = DefaultModuleTimeout
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var (
		wg     sync.WaitGroup
		errMu  sync.Mutex
		errs   []error
		sinkMu sync.Mutex
	)
	fail := func(m Module, code string, err error) {
		wrapped := fmt.Errorf("module %s: %w", m.Name(), err)
		logger.Warn("module incomplete", "module", m.Name(), "code", code, "err", err)
		errMu.Lock()
		errs = append(errs, wrapped)
		errMu.Unlock()
		sinkMu.Lock()
		defer sinkMu.Unlock()
		sink(Record{
			Module:    m.Name(),
			SiteClass: ModuleErrorSiteClass,
			MITRE:     []string{},
			Locus:     "module:" + m.Name(),
			Errors:    []RecordError{{Field: "module", Code: code, Msg: err.Error()}},
		})
	}

	for _, m := range r.modules {
		m := m
		wg.Add(1)
		go func() {
			defer wg.Done()
			mctx, cancel := context.WithTimeout(ctx, opts.ModuleTimeout)
			defer cancel()

			abandoned := false // guarded by sinkMu
			emit := func(rec Record) {
				sinkMu.Lock()
				defer sinkMu.Unlock()
				if !abandoned {
					sink(rec)
				}
			}

			start := time.Now()
			done := make(chan error, 1)
			go func() {
				defer func() {
					if p := recover(); p != nil {
						done <- &panicError{value: p, stack: debug.Stack()}
					}
				}()
				done <- m.Collect(mctx, emit)
			}()

			var err error
			select {
			case err = <-done:
			case <-mctx.Done():
				grace := time.NewTimer(abandonGrace)
				defer grace.Stop()
				select {
				case err = <-done:
				case <-grace.C:
					sinkMu.Lock()
					abandoned = true
					sinkMu.Unlock()
					fail(m, "ABANDONED", fmt.Errorf("ignored its deadline of %s", opts.ModuleTimeout))
					return
				}
			}

			var pe *panicError
			switch {
			case errors.As(err, &pe):
				logger.Error("module panic", "module", m.Name(),
					"panic", pe.value, "stack", string(pe.stack))
				fail(m, "PANIC", err)
			case errors.Is(mctx.Err(), context.DeadlineExceeded):
				// Also when err is nil: modules return early and cleanly on
				// cancellation, so a nil error after the deadline still
				// means the walk was cut short.
				fail(m, "TIMEOUT", fmt.Errorf("timeout after %s", opts.ModuleTimeout))
			case mctx.Err() != nil:
				fail(m, "CANCELED", mctx.Err())
			case err != nil:
				fail(m, "MODULE_ERROR", err)
			default:
				logger.Debug("module ok",
					"module", m.Name(), "elapsed", time.Since(start))
			}
		}()
	}

	wg.Wait()
	return errors.Join(errs...)
}

// panicError carries a recovered module panic to the runner goroutine.
type panicError struct {
	value any
	stack []byte
}

func (e *panicError) Error() string { return fmt.Sprintf("panic: %v", e.value) }
