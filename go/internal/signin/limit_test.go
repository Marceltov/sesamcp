package signin

import "testing"

func TestTheAddressIsTheOneTheProxiesWrote(t *testing.T) {
	cases := []struct {
		peer      string
		forwarded []string
		hops      int
		want      string
	}{
		{"203.0.113.9", []string{"198.51.100.1"}, 1, "203.0.113.9"}, // a public peer is no proxy of ours
		{"10.0.0.2", []string{"198.51.100.1, 203.0.113.9"}, 1, "203.0.113.9"},
		{"10.0.0.2", []string{"198.51.100.1, 203.0.113.9"}, 2, "198.51.100.1"},
		{"10.0.0.2", nil, 1, "10.0.0.2"},
	}
	for _, c := range cases {
		if got := Address(c.peer, c.forwarded, c.hops); got != c.want {
			t.Errorf("Address(%q, %q, %d) = %q, want %q", c.peer, c.forwarded, c.hops, got, c.want)
		}
	}
}

func TestAnIPv6NetworkIsOneAddress(t *testing.T) {
	a := Address("10.0.0.2", []string{"2001:db8:1:2:3::1"}, 1)
	b := Address("10.0.0.2", []string{"2001:db8:1:2:4::9"}, 1)
	if a != b {
		t.Fatalf("%q != %q", a, b)
	}
}

func TestTwentyGuessesThenAWait(t *testing.T) {
	l := newLimit()
	keys := map[string]int{"address:203.0.113.9": perAddress}
	for i := 0; i < perAddress; i++ {
		if _, wait := l.Reserve(keys); wait != 0 {
			t.Fatalf("guess %d had to wait", i+1)
		}
	}
	tried, wait := l.Reserve(keys)
	if wait == 0 {
		t.Fatal("the 21st guess was let through")
	}
	_ = tried
}
