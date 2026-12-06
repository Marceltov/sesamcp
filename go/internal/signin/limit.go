package signin

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// How often wrong sign-ins may be tried: per address and per account, over all sign-ins (limit.py). Kept in memory; a
// restart forgets.
const (
	window     = 15 * time.Minute
	perAddress = 20
	perAccount = 50 // higher: one who knows a name must not lock its person out with a few tries
	maxKeys    = 20_000
)

// Who may say in X-Forwarded-For whom it speaks for: a proxy on this machine or network.
var private = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func parseIP(text string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func isPrivate(a netip.Addr) bool {
	for _, n := range private {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

func chain(forwarded []string) []string {
	out := make([]string, 0, len(forwarded))
	for _, v := range forwarded {
		out = append(out, strings.Split(v, ",")...)
	}
	return out
}

// Address is who sent a request. A proxy appends whom it got the request from, so the entry that many hops from the end
// is the first a proxy wrote; what stands before it is the client's own claim. An IPv6 network counts as one.
func Address(peer string, forwarded []string, hops int) string {
	ip, ok := parseIP(peer)
	if !ok {
		return ""
	}
	if isPrivate(ip) {
		if c := chain(forwarded); len(c) > 0 {
			if chosen, ok := parseIP(c[max(0, len(c)-hops)]); ok {
				ip = chosen
			}
		}
	}
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// HopsHint is said once when MCP_PROXY_HOPS looks too low.
const HopsHint = "the address sign-ins are counted under is a private one, although X-Forwarded-For names another before it: " +
	"MCP_PROXY_HOPS is probably too low, and everyone counts as one"

// TooFewHops is whether the entry chosen is a proxy's: private, with another before it.
func TooFewHops(peer string, forwarded []string, hops int) bool {
	ip, ok := parseIP(peer)
	c := chain(forwarded)
	if !ok || !isPrivate(ip) || len(c) <= hops {
		return false
	}
	chosen, ok := parseIP(c[len(c)-hops])
	return ok && isPrivate(chosen)
}

// Limit counts tries per key within the window.
type Limit struct {
	mu    sync.Mutex
	tries map[string][]time.Time
	now   func() time.Time
}

func newLimit() *Limit { return &Limit{tries: map[string][]time.Time{}, now: time.Now} }

// Reserve counts one try under every key, before it is checked, to be given back when it was no wrong sign-in. When a
// key is at its limit nothing is counted, and wait is the whole seconds to wait.
func (l *Limit) Reserve(keys map[string]int) (tried time.Time, wait int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for key, limit := range keys {
		var kept []time.Time
		for _, t := range l.tries[key] {
			if t.After(now.Add(-window)) {
				kept = append(kept, t)
			}
		}
		if len(kept) >= limit {
			w := int(kept[0].Add(window).Sub(now).Seconds()) + 1
			wait = max(wait, w)
		}
		if len(kept) == 0 {
			delete(l.tries, key)
		} else {
			l.tries[key] = kept
		}
	}
	if wait > 0 {
		return time.Time{}, wait
	}
	for key := range keys {
		l.tries[key] = append(l.tries[key], now)
	}
	if len(l.tries) > maxKeys {
		for k, t := range l.tries {
			if !t[len(t)-1].After(now.Add(-window)) {
				delete(l.tries, k)
			}
		}
		for k := range l.tries {
			if len(l.tries) <= maxKeys {
				break
			}
			delete(l.tries, k)
		}
	}
	return now, 0
}

// GiveBack takes a reserved try back.
func (l *Limit) GiveBack(keys map[string]int, tried time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for key := range keys {
		tries := l.tries[key]
		for i, t := range tries {
			if t.Equal(tried) {
				tries = append(tries[:i], tries[i+1:]...)
				break
			}
		}
		if len(tries) == 0 {
			delete(l.tries, key)
		} else {
			l.tries[key] = tries
		}
	}
}
