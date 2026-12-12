package operations

import (
	"context"
	"sync"
	"time"

	"zoneforge/internal/i18n"
)

// Runner executes long operations in the background.
//
// The reason it exists: provisioning a zone across four nodes takes as long as
// the slowest of them, and a browser that waits on that gives an operator no
// feedback and no way to tell a slow node from a hung request. The work is
// started, an operation id comes back immediately, and the interface polls.
type Runner struct {
	store *Store

	mu       sync.Mutex
	inFlight map[string]context.CancelFunc
}

func NewRunner(store *Store) *Runner {
	return &Runner{store: store, inFlight: map[string]context.CancelFunc{}}
}

// Go starts work in the background and returns the operation it will report
// into.
//
// The context deliberately does not come from the HTTP request: a browser tab
// that closes must not cancel a zone provisioning halfway through. It is bound
// to the process instead, with a generous ceiling.
func (r *Runner) Go(parent context.Context, in StartInput, work func(ctx context.Context, rec *Recorder)) (*Operation, error) {
	rec, err := r.store.Start(parent, in)
	if err != nil {
		return nil, err
	}

	operation := rec.Operation()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 15*time.Minute)

	r.mu.Lock()
	r.inFlight[operation.ID] = cancel
	r.mu.Unlock()

	go func() {
		defer cancel()
		defer func() {
			r.mu.Lock()
			delete(r.inFlight, operation.ID)
			r.mu.Unlock()

			// A panic inside an operation must be visible as a failed
			// operation, not as a process that quietly disappeared.
			if recovered := recover(); recovered != nil {
				rec.Note(ctx, i18n.TC(parent, "operations.cancelled"), i18n.TC(parent, "operations.internal_error_note"))
				rec.Finish(context.Background(), i18n.TC(parent, "operations.internal_error_finish"))
			}
		}()

		work(ctx, rec)
	}()

	return operation, nil
}

// Cancel asks a running operation to stop. Steps already performed on a name
// server are not undone - they are recorded and stay.
func (r *Runner) Cancel(operationID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	cancel, ok := r.inFlight[operationID]
	if !ok {
		return false
	}
	cancel()
	return true
}

// Running reports how many operations are currently in flight.
func (r *Runner) Running() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inFlight)
}

// IsRunning reports whether one specific operation is still going.
func (r *Runner) IsRunning(operationID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.inFlight[operationID]
	return ok
}
