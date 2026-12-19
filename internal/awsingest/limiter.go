package awsingest

import (
	"context"
	"sync"
	"time"
)

// limiter is a token-bucket rate limiter, safe for concurrent use. It takes an
// injectable clock and sleep so tests can drive its timing without real waits:
// a test supplies a `now` that reads a fake clock and a `sleep` that advances
// that same clock, so the "N events within T" bound can be asserted directly.
type limiter struct {
	mu     sync.Mutex
	tokens float64
	burst  float64
	perSec float64
	last   time.Time
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
}

func newLimiter(perSec, burst float64, now func() time.Time, sleep func(context.Context, time.Duration) error) *limiter {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	if burst < 1 {
		burst = 1
	}
	return &limiter{tokens: burst, burst: burst, perSec: perSec, last: now(), now: now, sleep: sleep}
}

// sleepCtx sleeps for d, returning early if ctx is cancelled.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// tokenEpsilon absorbs float rounding. The sleep duration is integer
// nanoseconds, so refilling `need` seconds can leave tokens a hair under 1
// (e.g. 0.999999999); without this slack the next need rounds to a 0ns sleep,
// the clock never advances, and wait spins. Treating "within epsilon of 1" as
// ready, and sleeping at least 1ns while short, keeps it strictly progressing.
const tokenEpsilon = 1e-9

// wait blocks until one token is available or ctx is cancelled.
func (l *limiter) wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := l.now()
		if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
			l.tokens += elapsed * l.perSec
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.last = now
		}
		if l.tokens >= 1-tokenEpsilon {
			l.tokens--
			l.mu.Unlock()
			return nil
		}
		need := (1 - l.tokens) / l.perSec
		d := time.Duration(need * float64(time.Second))
		if d <= 0 {
			d = 1
		}
		l.mu.Unlock()
		if err := l.sleep(ctx, d); err != nil {
			return err
		}
	}
}
