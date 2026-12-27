package ingest

// Progress reporting for a long ingest (owner item 2.e). It prints files
// done, records read, a records-per-second rate and an ETA to a writer on a
// fixed interval, from a background goroutine. It never touches the run's hot
// path: it samples Run.Stats, which reads only atomics, so it cannot change
// the numbers the run measures (AGENTS.md "Never taint the measurement").

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Sampler is what Progress reads: inputs done so far and records read. Run
// implements it (Run.Stats).
type Sampler interface {
	Stats() (files int64, records uint64)
}

// Progress prints a run's progress until Stop. Create it with NewProgress and
// defer Stop; Stop prints a final line.
type Progress struct {
	w        io.Writer
	src      Sampler
	total    int
	every    time.Duration
	now      func() time.Time
	start    time.Time
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// DefaultProgressInterval is how often progress prints when NewProgress is
// given a zero interval: often enough to feel live, rare enough to stay off
// the hot path and quiet in a log.
const DefaultProgressInterval = time.Second

// NewProgress starts printing progress to w every interval (DefaultProgress-
// Interval when zero). total is the number of inputs the run will read, for
// the ETA; 0 means it is unknown and only a count and rate are shown. now is
// the clock (time.Now when nil). The returned Progress must be stopped.
func NewProgress(w io.Writer, src Sampler, total int, interval time.Duration, now func() time.Time) *Progress {
	if interval <= 0 {
		interval = DefaultProgressInterval
	}
	if now == nil {
		now = time.Now
	}
	p := &Progress{w: w, src: src, total: total, every: interval, now: now, start: now(),
		stop: make(chan struct{}), done: make(chan struct{})}
	go p.loop()
	return p
}

func (p *Progress) loop() {
	defer close(p.done)
	t := time.NewTicker(p.every)
	defer t.Stop()
	var lastRecords uint64
	last := p.start
	for {
		select {
		case <-p.stop:
			return
		case now := <-t.C:
			files, records := p.src.Stats()
			dt := now.Sub(last).Seconds()
			var rate float64
			if dt > 0 {
				rate = float64(records-lastRecords) / dt
			}
			lastRecords, last = records, now
			p.print(now, files, records, rate, false)
		}
	}
}

// print writes one progress line. final is set by Stop for the summary line.
func (p *Progress) print(now time.Time, files int64, records uint64, rate float64, final bool) {
	elapsed := now.Sub(p.start)
	var b []byte
	label := "progress"
	if final {
		label = "done"
	}
	if p.total > 0 {
		b = fmt.Appendf(b, "simple-change: %s: %d/%d files", label, files, p.total)
	} else {
		b = fmt.Appendf(b, "simple-change: %s: %d files", label, files)
	}
	b = fmt.Appendf(b, ", %d records", records)
	if final {
		avg := 0.0
		if s := elapsed.Seconds(); s > 0 {
			avg = float64(records) / s
		}
		b = fmt.Appendf(b, ", %.0f rec/s avg, %s elapsed\n", avg, elapsed.Round(time.Second))
	} else {
		b = fmt.Appendf(b, ", %.0f rec/s", rate)
		if eta, ok := p.eta(files, elapsed); ok {
			b = fmt.Appendf(b, ", ETA %s", eta.Round(time.Second))
		}
		b = append(b, '\n')
	}
	_, _ = p.w.Write(b)
}

// eta estimates the time left from the share of files done. It is a rough
// guide, not a promise: files differ in size.
func (p *Progress) eta(files int64, elapsed time.Duration) (time.Duration, bool) {
	if p.total <= 0 || files <= 0 || int(files) >= p.total {
		return 0, false
	}
	per := elapsed / time.Duration(files)
	return per * time.Duration(int64(p.total)-files), true
}

// Stop ends the reporting and prints a final summary line. It is safe to call
// more than once.
func (p *Progress) Stop() {
	p.stopOnce.Do(func() {
		close(p.stop)
		<-p.done
		files, records := p.src.Stats()
		p.print(p.now(), files, records, 0, true)
	})
}

// IsTerminal reports whether w is a character device (a terminal), so a
// caller can keep progress off a pipe or a redirected file without taking a
// new dependency. A writer that is not an *os.File is treated as not a
// terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
