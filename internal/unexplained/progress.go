package unexplained

import (
	"cmp"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// GlobalRegion is where CloudTrail logs global services such as IAM and STS;
// a backfill always reads it, so it is always listed, even before any of its
// events arrive.
const GlobalRegion = "us-east-1"

// RegionProgress is how much of the backfill window one account and region
// has read, from the coverage intervals ingest records.
type RegionProgress struct {
	Account string `json:"account"`
	Region  string `json:"region"`
	// ReadShare is the part of the window covered by backfilled intervals,
	// 0 to 1.
	ReadShare float64 `json:"read_share"`
	// ReadFrom and ReadTo bound what was read inside the window, when
	// anything was.
	ReadFrom *time.Time `json:"read_from,omitempty"`
	ReadTo   *time.Time `json:"read_to,omitempty"`
	// FailedShare is the part of the window a read failed for.
	FailedShare float64 `json:"failed_share"`
}

// Backfill is the backfill progress of one org.
type Backfill struct {
	WindowFrom time.Time        `json:"window_from"`
	WindowTo   time.Time        `json:"window_to"`
	Regions    []RegionProgress `json:"regions"`
	// ReadShare is the mean over regions; 0 when no region is known.
	ReadShare float64 `json:"read_share"`
	// Complete is true when every listed region has read the whole window.
	Complete bool `json:"complete"`
	// ReadFrom and ReadTo bound what any region read inside the window, and
	// ReadSeconds is how long the union of every region's reads covers: a
	// few hours read in full is shown as those hours, not as a share of a
	// window of many days. Zero values when nothing was read.
	ReadFrom    time.Time `json:"-"`
	ReadTo      time.Time `json:"-"`
	ReadSeconds int64     `json:"-"`
}

type span struct{ from, to time.Time }

// Progress measures the management-event coverage of each account and region
// against the window [to-days, to]. Data-event streams are left out: a
// LookupEvents backfill reads management events only.
func Progress(ivs []timeline.Interval, to time.Time, days int) Backfill {
	from := to.Add(-time.Duration(days) * 24 * time.Hour)
	b := Backfill{WindowFrom: from.UTC(), WindowTo: to.UTC(), Regions: []RegionProgress{}}
	type key struct{ account, region string }
	read := map[key][]span{}
	failed := map[key][]span{}
	accounts := map[string]bool{}
	for _, iv := range ivs {
		if iv.EventClass != "" && iv.EventClass != "management" {
			continue
		}
		k := key{iv.Tenant, iv.Region}
		accounts[iv.Tenant] = true
		s := span{maxTime(iv.From, from), minTime(iv.To, to)}
		switch iv.Status {
		case timeline.CoverageBackfilled:
			if _, ok := read[k]; !ok {
				read[k] = nil
			}
			if !s.to.Before(s.from) {
				read[k] = append(read[k], s)
			}
		case timeline.CoverageFailed:
			if !s.to.Before(s.from) {
				failed[k] = append(failed[k], s)
			}
		}
	}
	for a := range accounts {
		if _, ok := read[key{a, GlobalRegion}]; !ok {
			read[key{a, GlobalRegion}] = nil
		}
	}
	for k := range failed {
		if _, ok := read[k]; !ok {
			read[k] = nil
		}
	}
	window := to.Sub(from)
	var all []span
	for _, spans := range read {
		all = append(all, spans...)
	}
	if u := merge(all); len(u) > 0 {
		b.ReadFrom, b.ReadTo = u[0].from.UTC(), u[len(u)-1].to.UTC()
		b.ReadSeconds = int64(total(u) / time.Second)
	}
	for k, spans := range read {
		p := RegionProgress{Account: k.account, Region: k.region}
		merged := merge(spans)
		if len(merged) > 0 && window > 0 {
			f, t := merged[0].from.UTC(), merged[len(merged)-1].to.UTC()
			p.ReadFrom, p.ReadTo = &f, &t
			p.ReadShare = min(1, float64(total(merged))/float64(window))
		}
		if window > 0 {
			p.FailedShare = min(1, float64(total(merge(failed[k])))/float64(window))
		}
		b.Regions = append(b.Regions, p)
	}
	slices.SortFunc(b.Regions, func(x, y RegionProgress) int {
		return cmp.Or(cmp.Compare(x.Account, y.Account), cmp.Compare(x.Region, y.Region))
	})
	b.Complete = len(b.Regions) > 0
	for _, r := range b.Regions {
		b.ReadShare += r.ReadShare
		if r.ReadShare < 1 {
			b.Complete = false
		}
	}
	if len(b.Regions) > 0 {
		b.ReadShare /= float64(len(b.Regions))
	}
	return b
}

// merge joins overlapping spans; CloudTrail times are whole seconds, so spans
// one second apart are contiguous.
func merge(spans []span) []span {
	if len(spans) == 0 {
		return nil
	}
	s := slices.Clone(spans)
	slices.SortFunc(s, func(a, b span) int { return a.from.Compare(b.from) })
	out := []span{s[0]}
	for _, x := range s[1:] {
		last := &out[len(out)-1]
		if !x.from.After(last.to.Add(time.Second)) {
			last.to = maxTime(last.to, x.to)
			continue
		}
		out = append(out, x)
	}
	return out
}

func total(spans []span) time.Duration {
	var d time.Duration
	for _, s := range spans {
		d += s.to.Sub(s.from)
	}
	return d
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
