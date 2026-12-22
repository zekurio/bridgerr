package directory

import (
	"sort"
	"sync"
	"time"
)

// Queue collects users that need reconciliation and runs it once the IdP
// has gone quiet.
//
// An IdP sync is a burst of requests that only make sense together: a user
// is created before the group that grants access is updated, a rename
// removes someone from one group before adding them to the next. Acting on
// each request alone would suspend accounts only to resume them a moment
// later, and a suspend hook may be destructive (cleared passwords, ended
// sessions). The queue therefore waits for Quiet without new work, but
// never longer than Max after the first change.
type Queue struct {
	quiet, max time.Duration
	run        func(subs []string)

	mu      sync.Mutex
	dirty   map[string]bool
	first   time.Time
	timer   *time.Timer
	stopped bool

	// running is held for reading by every batch; Flush and Stop wait for it.
	// Batches may overlap: one that waits for a hanging app must not keep a
	// later deactivation from reaching the others.
	running sync.RWMutex
}

// NewQueue creates a queue that calls run with the sorted subs of a batch. run
// may be called again before it has returned.
func NewQueue(quiet, max time.Duration, run func(subs []string)) *Queue {
	if max < quiet {
		max = quiet
	}
	return &Queue{quiet: quiet, max: max, run: run, dirty: map[string]bool{}}
}

// Add marks users as needing reconciliation.
func (q *Queue) Add(subs ...string) {
	if len(subs) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}
	now := time.Now()
	if len(q.dirty) == 0 {
		q.first = now
	}
	for _, s := range subs {
		if s != "" {
			q.dirty[s] = true
		}
	}
	if len(q.dirty) == 0 {
		return
	}
	delay := q.quiet
	if left := q.max - now.Sub(q.first); left < delay {
		delay = max(left, 0)
	}
	if q.timer != nil {
		q.timer.Stop()
	}
	// A timer that fires although it was replaced finds either nothing or
	// work that is due anyway; both are harmless.
	q.timer = time.AfterFunc(delay, q.fire)
}

func (q *Queue) take() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.dirty) == 0 {
		return nil
	}
	subs := make([]string, 0, len(q.dirty))
	for s := range q.dirty {
		subs = append(subs, s)
	}
	sort.Strings(subs)
	q.dirty = map[string]bool{}
	return subs
}

func (q *Queue) fire() {
	q.running.RLock()
	defer q.running.RUnlock()
	if subs := q.take(); len(subs) > 0 {
		q.run(subs)
	}
}

// Flush reconciles everything queued so far and waits for it.
func (q *Queue) Flush() {
	q.fire()
	q.running.Lock()
	defer q.running.Unlock()
}

// Stop flushes the queue and rejects further work.
func (q *Queue) Stop() {
	q.mu.Lock()
	q.stopped = true
	if q.timer != nil {
		q.timer.Stop()
	}
	q.mu.Unlock()
	q.Flush()
}
