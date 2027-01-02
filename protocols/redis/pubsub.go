package redis

import (
	"sort"
	"sync"
)

// ChannelStat describes active subscriber counts for a single channel or pattern.
type ChannelStat struct {
	Name        string `json:"name"`
	Subscribers int    `json:"subscribers"`
	IsPattern   bool   `json:"isPattern"`
}

// PubSubMessageView records a recent message dispatched through the server broker.
type PubSubMessageView struct {
	Time       string `json:"time"`
	Channel    string `json:"channel"`
	Pattern    string `json:"pattern,omitempty"`
	Message    string `json:"message"`
	Recipients int    `json:"recipients"`
}

type pubsubBroker struct {
	mu       sync.RWMutex
	channels map[string]map[*redisSession]struct{}
	patterns map[string]map[*redisSession]struct{}
	history  []PubSubMessageView
}

func newPubSubBroker() *pubsubBroker {
	return &pubsubBroker{
		channels: make(map[string]map[*redisSession]struct{}),
		patterns: make(map[string]map[*redisSession]struct{}),
	}
}

func (b *pubsubBroker) subscribe(sess *redisSession, ch string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.channels[ch] == nil {
		b.channels[ch] = make(map[*redisSession]struct{})
	}
	b.channels[ch][sess] = struct{}{}
	sess.subChannels[ch] = struct{}{}
	return len(sess.subChannels) + len(sess.subPatterns)
}

func (b *pubsubBroker) unsubscribe(sess *redisSession, ch string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if subs, ok := b.channels[ch]; ok {
		delete(subs, sess)
		if len(subs) == 0 {
			delete(b.channels, ch)
		}
	}
	delete(sess.subChannels, ch)
	return len(sess.subChannels) + len(sess.subPatterns)
}

func (b *pubsubBroker) psubscribe(sess *redisSession, pat string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.patterns[pat] == nil {
		b.patterns[pat] = make(map[*redisSession]struct{})
	}
	b.patterns[pat][sess] = struct{}{}
	sess.subPatterns[pat] = struct{}{}
	return len(sess.subChannels) + len(sess.subPatterns)
}

func (b *pubsubBroker) punsubscribe(sess *redisSession, pat string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if subs, ok := b.patterns[pat]; ok {
		delete(subs, sess)
		if len(subs) == 0 {
			delete(b.patterns, pat)
		}
	}
	delete(sess.subPatterns, pat)
	return len(sess.subChannels) + len(sess.subPatterns)
}

func (b *pubsubBroker) removeSession(sess *redisSession) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range sess.subChannels {
		if subs, ok := b.channels[ch]; ok {
			delete(subs, sess)
			if len(subs) == 0 {
				delete(b.channels, ch)
			}
		}
	}
	clear(sess.subChannels)
	for pat := range sess.subPatterns {
		if subs, ok := b.patterns[pat]; ok {
			delete(subs, sess)
			if len(subs) == 0 {
				delete(b.patterns, pat)
			}
		}
	}
	clear(sess.subPatterns)
}

func (b *pubsubBroker) subCount(sess *redisSession) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(sess.subChannels) + len(sess.subPatterns)
}

func (b *pubsubBroker) listSessionChannels(sess *redisSession) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(sess.subChannels))
	for ch := range sess.subChannels {
		out = append(out, ch)
	}
	sort.Strings(out)
	return out
}

func (b *pubsubBroker) listSessionPatterns(sess *redisSession) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(sess.subPatterns))
	for pat := range sess.subPatterns {
		out = append(out, pat)
	}
	sort.Strings(out)
	return out
}

type pubsubDelivery struct {
	sess    *redisSession
	pattern string // non-empty for pmessage
}

func (b *pubsubBroker) publish(ts, channel, message string) (int, []pubsubDelivery) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var targets []pubsubDelivery
	if subs, ok := b.channels[channel]; ok {
		for sess := range subs {
			targets = append(targets, pubsubDelivery{sess: sess})
		}
	}
	for pat, subs := range b.patterns {
		if GlobMatch(pat, channel) {
			for sess := range subs {
				targets = append(targets, pubsubDelivery{sess: sess, pattern: pat})
			}
		}
	}
	b.history = append(b.history, PubSubMessageView{
		Time:       ts,
		Channel:    channel,
		Message:    truncateStr(message, 200),
		Recipients: len(targets),
	})
	if len(b.history) > 100 {
		b.history = b.history[len(b.history)-100:]
	}
	return len(targets), targets
}

func (b *pubsubBroker) channelsMatching(pattern string) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(b.channels))
	for ch := range b.channels {
		if pattern == "" || pattern == "*" || GlobMatch(pattern, ch) {
			out = append(out, ch)
		}
	}
	sort.Strings(out)
	return out
}

func (b *pubsubBroker) numSub(names []string) []Pair {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Pair, len(names))
	for i, name := range names {
		out[i] = Pair{Key: BulkStr(name), Val: IntVal(int64(len(b.channels[name])))}
	}
	return out
}

func (b *pubsubBroker) numPat() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.patterns)
}

func (b *pubsubBroker) snapshot() ([]ChannelStat, []PubSubMessageView) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	stats := make([]ChannelStat, 0, len(b.channels)+len(b.patterns))
	for ch, subs := range b.channels {
		stats = append(stats, ChannelStat{Name: ch, Subscribers: len(subs), IsPattern: false})
	}
	for pat, subs := range b.patterns {
		stats = append(stats, ChannelStat{Name: pat, Subscribers: len(subs), IsPattern: true})
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].IsPattern != stats[j].IsPattern {
			return !stats[i].IsPattern
		}
		return stats[i].Name < stats[j].Name
	})
	hist := make([]PubSubMessageView, len(b.history))
	copy(hist, b.history)
	return stats, hist
}
