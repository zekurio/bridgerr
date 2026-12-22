package directory

import (
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// A batch that waits for a hanging app must not hold up the next one.
func TestBatchesOverlap(t *testing.T) {
	hang, ran := make(chan struct{}), make(chan []string, 2)
	var finished atomic.Int32
	q := NewQueue(time.Millisecond, time.Millisecond, func(subs []string) {
		ran <- subs
		if slices.Contains(subs, "stuck") {
			<-hang
		}
		finished.Add(1)
	})
	want := func(sub string) {
		t.Helper()
		q.Add(sub)
		select {
		case got := <-ran:
			if !slices.Equal(got, []string{sub}) {
				t.Fatalf("batch %v, want %s", got, sub)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waits", sub)
		}
	}
	want("stuck")
	want("next")

	// Flush and Stop wait for everything that is under way.
	flushed := make(chan struct{})
	go func() { q.Flush(); close(flushed) }()
	select {
	case <-flushed:
		t.Fatal("Flush did not wait")
	case <-time.After(20 * time.Millisecond):
	}
	close(hang)
	<-flushed
	if n := finished.Load(); n != 2 {
		t.Fatalf("%d batches finished", n)
	}
	q.Stop()
	q.Add("late")
	q.Flush()
	if n := finished.Load(); n != 2 {
		t.Fatal("a stopped queue took more work")
	}
}
