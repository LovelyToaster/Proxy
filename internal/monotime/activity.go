package monotime

import (
	"sync/atomic"
	"time"
)

var start = time.Now()

// Tick returns elapsed monotonic time for a time.Now sample. Zero is reserved
// for activity that has not been recorded yet.
func Tick(now time.Time) time.Duration {
	return now.Sub(start) + time.Nanosecond
}

type Activity struct {
	last atomic.Int64
}

func (a *Activity) Touch(tick, interval time.Duration) bool {
	previous := time.Duration(a.last.Load())
	if previous != 0 && (tick <= previous || tick-previous < interval) {
		return false
	}
	return a.last.CompareAndSwap(int64(previous), int64(tick))
}

func (a *Activity) Age(tick time.Duration) time.Duration {
	return tick - time.Duration(a.last.Load())
}

type IdleDeadline struct {
	activity Activity
	timeout  time.Duration
	interval time.Duration
}

func NewIdleDeadline(timeout time.Duration) *IdleDeadline {
	return &IdleDeadline{timeout: timeout, interval: min(time.Second, timeout/4)}
}

func (d *IdleDeadline) Next() (time.Time, bool) {
	now := time.Now()
	return d.next(now, Tick(now))
}

func (d *IdleDeadline) next(now time.Time, tick time.Duration) (time.Time, bool) {
	if d.timeout <= 0 || !d.activity.Touch(tick, d.interval) {
		return time.Time{}, false
	}
	return now.Add(d.timeout), true
}
