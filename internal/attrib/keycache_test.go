package attrib

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// keyCache answers every window from one read per key, with what a store
// read of that window returns, and caches a key with no session too.
func TestKeyCache(t *testing.T) {
	at := func(sec int) time.Time { return time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC) }
	all := []timeline.Session{{EventID: "a", IssuedAt: at(1)}, {EventID: "b", IssuedAt: at(5)}, {EventID: "c", IssuedAt: at(9)}}
	reads := map[string]int{}
	c := newKeyCache(func(key string) ([]timeline.Session, error) {
		reads[key]++
		if key == "bad" {
			return nil, errors.New("down")
		}
		if key == "k" {
			return all, nil
		}
		return nil, nil
	})
	ids := func(ss []timeline.Session) []string {
		var out []string
		for _, s := range ss {
			out = append(out, s.EventID)
		}
		return out
	}
	for _, tc := range []struct {
		from, to time.Time
		want     []string
	}{
		{time.Time{}, at(100), []string{"a", "b", "c"}},
		{at(5), at(9), []string{"b", "c"}},
		{at(2), at(4), nil},
		{time.Time{}, at(1), []string{"a"}},
	} {
		got, err := c.lookup("k", tc.from, tc.to)
		if err != nil || !slices.Equal(ids(got), tc.want) {
			t.Errorf("[%s, %s]: %v %v, want %v", tc.from, tc.to, ids(got), err, tc.want)
		}
	}
	for range 3 {
		if ss, err := c.lookup("none", time.Time{}, at(100)); err != nil || ss != nil {
			t.Errorf("unknown key: %v %v", ss, err)
		}
	}
	if _, err := c.lookup("bad", time.Time{}, at(1)); err == nil {
		t.Error("a failed read is not an error")
	}
	if ss, _ := c.lookup("", time.Time{}, at(1)); ss != nil || reads[""] != 0 {
		t.Error("an empty key was read")
	}
	if reads["k"] != 1 || reads["none"] != 1 {
		t.Errorf("reads %v, want one per key", reads)
	}
}
