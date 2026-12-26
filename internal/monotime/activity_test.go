package monotime

import (
	"testing"
	"time"
)

func TestClockJumpDeadlineThrottle(t *testing.T) {
	const timeout = 300 * time.Millisecond
	clock := NewIdleDeadline(timeout)
	disabled := NewIdleDeadline(0)
	base := time.Unix(10000, 0)
	for i := range 10 {
		elapsed := time.Duration(i) * 55 * time.Millisecond
		wall := base.Add(elapsed)
		switch {
		case i >= 6:
			wall = wall.Add(time.Hour)
		case i >= 3:
			wall = wall.Add(-time.Hour)
		}
		tick := elapsed + time.Nanosecond
		deadline, updated := clock.next(wall, tick)
		if updated != (i%2 == 0) {
			t.Fatalf("sample %d updated=%t at %s, want update only on each 110ms of elapsed time", i, updated, wall)
		}
		if updated && !deadline.Equal(wall.Add(timeout)) {
			t.Fatalf("deadline %s does not match sample %s plus %s", deadline, wall, timeout)
		}
		if _, updated := disabled.next(wall, tick); updated {
			t.Fatal("disabled timeout produced a deadline")
		}
	}
}
