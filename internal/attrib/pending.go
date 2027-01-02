package attrib

import (
	"encoding/binary"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// pendingTracker holds the answers an incremental run must work out: new
// changes (stored since the mark) and stored answers reopened by a link.
// It stores their full event keys while they are small, because an
// incremental run needs those keys to recompute each answer. As soon as a
// refill is certain, the keys are replaced by 128-bit fingerprints; a
// refill answers the whole store and only needs the counts, so millions of
// pending answers cost tens of megabytes instead of hundreds.
type pendingTracker struct {
	org    string
	hk     hashKey
	hashed bool
	// keys maps the encoded event key to true for a new change, false for
	// a stored answer reopened through a link (never hashed mode).
	keys map[string]bool
	// hashed mode: newSet are the new changes, reopened the other pending
	// answers. A key in newSet is not counted as reopened by a link.
	newSet   linkSet
	reopened linkSet
	// newCount and reopenedCount are the unique keys of each kind.
	newCount, reopenedCount int
}

func newPendingTracker(org string, hk hashKey) *pendingTracker {
	return &pendingTracker{org: org, hk: hk, keys: map[string]bool{}}
}

// answerKeyString encodes an event key without a separator byte that a
// field could contain: each field is length-prefixed.
func answerKeyString(k timeline.EventKey) string {
	n := 3 * binary.MaxVarintLen64
	for _, s := range []string{k.Source, k.Tenant, k.EventID} {
		n += len(s)
	}
	b := make([]byte, 0, n)
	b = binary.AppendUvarint(b, uint64(len(k.Source)))
	b = append(b, k.Source...)
	b = binary.AppendUvarint(b, uint64(len(k.Tenant)))
	b = append(b, k.Tenant...)
	b = binary.AppendUvarint(b, uint64(len(k.EventID)))
	b = append(b, k.EventID...)
	return string(b)
}

func readUvarintString(s string) (uint64, int) {
	var x uint64
	var shift uint
	for i := 0; i < len(s) && i < binary.MaxVarintLen64; i++ {
		b := s[i]
		if b < 0x80 {
			if i == binary.MaxVarintLen64-1 && b > 1 {
				return 0, -1
			}
			return x | uint64(b)<<shift, i + 1
		}
		x |= uint64(b&0x7f) << shift
		shift += 7
	}
	return 0, -1
}

func decodeAnswerKey(org, s string) (timeline.EventKey, bool) {
	k := timeline.EventKey{Org: org}
	for _, dst := range []*string{&k.Source, &k.Tenant, &k.EventID} {
		u, n := readUvarintString(s)
		if n <= 0 || u > uint64(len(s)-n) {
			return k, false
		}
		*dst = s[n : n+int(u)]
		s = s[n+int(u):]
	}
	return k, true
}

func (hk hashKey) answerKeyHash(k timeline.EventKey) linkHash {
	return hk.hashParts("E", k.Source, k.Tenant, k.EventID)
}

// addNew records a change stored since the mark.
func (p *pendingTracker) addNew(k timeline.EventKey) {
	if p.hashed {
		if p.newSet.add(p.hk.answerKeyHash(k)) {
			p.newCount++
		}
		return
	}
	ks := answerKeyString(k)
	if _, ok := p.keys[ks]; !ok {
		p.keys[ks] = true
		p.newCount++
	}
}

// reopen records one stored answer returned by a link query. It reports
// whether the incremental path's per-link reopened count includes this
// answer: every answer a link returns that is not a new change counts,
// even when another link already put it in the pending set.
func (p *pendingTracker) reopen(k timeline.EventKey) (counted bool) {
	if p.hashed {
		h := p.hk.answerKeyHash(k)
		if p.newSet.contains(h) {
			return false
		}
		if p.reopened.add(h) {
			p.reopenedCount++
		}
		return true
	}
	ks := answerKeyString(k)
	isNew, ok := p.keys[ks]
	if !ok {
		p.keys[ks] = false
		p.reopenedCount++
		return true
	}
	return !isNew
}

// count is how many unique answers are pending.
func (p *pendingTracker) count() int {
	if p.hashed {
		return p.newCount + p.reopenedCount
	}
	return len(p.keys)
}

// hashKeys switches to fingerprint sets, preserving the new/reopened
// split and the counts already accumulated. It is called once a refill is
// certain, at any point before or while links are queried.
func (p *pendingTracker) hashKeys() {
	if p.hashed {
		return
	}
	for ks, isNew := range p.keys {
		k, ok := decodeAnswerKey(p.org, ks)
		if !ok {
			continue
		}
		h := p.hk.answerKeyHash(k)
		if isNew {
			p.newSet.add(h)
		} else {
			p.reopened.add(h)
		}
	}
	p.keys = nil
	p.hashed = true
}

// eventKeys returns the pending keys for the incremental path. It is only
// called in map mode; a hashed tracker is never used incrementally.
func (p *pendingTracker) eventKeys() []timeline.EventKey {
	keys := make([]timeline.EventKey, 0, len(p.keys))
	for ks := range p.keys {
		if k, ok := decodeAnswerKey(p.org, ks); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

func (p *pendingTracker) clear() {
	p.keys = nil
	p.newSet = linkSet{}
	p.reopened = linkSet{}
}

// countsReopen reports whether a key returned by a link counts in the
// link's Reopened total (a key that is not a new change), without changing
// the tracker. It is used when a fallback answers a duplicate link query.
func (p *pendingTracker) countsReopen(k timeline.EventKey) bool {
	if p.hashed {
		return !p.newSet.contains(p.hk.answerKeyHash(k))
	}
	isNew, ok := p.keys[answerKeyString(k)]
	return !ok || !isNew
}
