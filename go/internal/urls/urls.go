// Package urls splits URLs the way Python's urllib.parse.urlsplit does, so that what the Python service accepts, refuses or
// shows of a URL is the same here. net/url is stricter in places (it refuses a password with some characters) and its errors
// repeat the URL, which may hold a secret.
package urls

import (
	"errors"
	"strconv"
	"strings"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// Split is a URL in its five parts, as urlsplit gives them.
type Split struct {
	Scheme, Netloc, Path, Query, Fragment string
}

func schemeChar(c byte, first bool) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
		return true
	}
	return !first && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')
}

// Parse is urlsplit: it never fails, except on a netloc whose brackets don't close.
func Parse(raw string) (Split, error) {
	// urlsplit drops leading C0 controls and spaces, and removes tabs and newlines anywhere
	raw = strings.TrimLeft(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(raw)
	var s Split
	if i := strings.IndexByte(raw, ':'); i > 0 {
		ok := true
		for j := 0; j < i; j++ {
			if !schemeChar(raw[j], j == 0) {
				ok = false
				break
			}
		}
		if ok {
			s.Scheme, raw = strings.ToLower(raw[:i]), raw[i+1:]
		}
	}
	if strings.HasPrefix(raw, "//") {
		rest := raw[2:]
		end := len(rest)
		for _, c := range "/?#" {
			if i := strings.IndexRune(rest, c); i >= 0 && i < end {
				end = i
			}
		}
		s.Netloc, raw = rest[:end], rest[end:]
		if strings.Contains(s.Netloc, "[") != strings.Contains(s.Netloc, "]") {
			return s, errors.New("invalid IPv6 URL")
		}
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		s.Fragment, raw = raw[i+1:], raw[:i]
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		s.Query, raw = raw[i+1:], raw[:i]
	}
	s.Path = raw
	return s, nil
}

func (s Split) hostport() string {
	at := strings.LastIndexByte(s.Netloc, '@')
	return s.Netloc[at+1:]
}

// Hostname is the host in lower case, without brackets, port or user; "" when there is none.
func (s Split) Hostname() string {
	hp := s.hostport()
	if strings.HasPrefix(hp, "[") {
		if i := strings.IndexByte(hp, ']'); i > 0 {
			return strings.ToLower(hp[1:i])
		}
	}
	if i := strings.IndexByte(hp, ':'); i >= 0 {
		hp = hp[:i]
	}
	return strings.ToLower(hp)
}

// Port is the port, -1 when there is none; an error for one that is no number from 0 to 65535.
func (s Split) Port() (int, error) {
	hp := s.hostport()
	if strings.HasPrefix(hp, "[") {
		i := strings.IndexByte(hp, ']')
		if i < 0 {
			return -1, nil
		}
		hp = hp[i+1:]
	}
	i := strings.IndexByte(hp, ':')
	if i < 0 {
		return -1, nil
	}
	p := hp[i+1:]
	if p == "" {
		return -1, nil
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return -1, errors.New("port is no number")
		}
	}
	n, err := strconv.Atoi(p)
	if err != nil || n > 65535 {
		return -1, errors.New("port out of range")
	}
	return n, nil
}

// User is the user and the password, each nil when absent (as urlsplit's username and password).
func (s Split) User() (user, password *string) {
	at := strings.LastIndexByte(s.Netloc, '@')
	if at < 0 {
		return nil, nil
	}
	info := s.Netloc[:at]
	if i := strings.IndexByte(info, ':'); i >= 0 {
		u, p := info[:i], info[i+1:]
		return &u, &p
	}
	return &info, nil
}

// Unquote is urllib's unquote: %XX sequences become bytes, an invalid one stays as it is.
func Unquote(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(v))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// Origin is scheme://netloc, as the Python service compares origins.
func Origin(raw string) string {
	s, _ := Parse(raw)
	return s.Scheme + "://" + s.Netloc
}

// HTTPURL normalises a URL the way pydantic's AnyHttpUrl prints it: an http(s) URL with a host, and "/" for an empty
// path. ok is false for anything else.
func HTTPURL(raw string) (string, bool) {
	s, err := Parse(strings.TrimSpace(raw))
	if err != nil || (s.Scheme != schemeHTTP && s.Scheme != schemeHTTPS) || s.Hostname() == "" {
		return "", false
	}
	if _, err := s.Port(); err != nil {
		return "", false
	}
	return s.normal(), true
}

// AnyURL normalises a URL the way pydantic's AnyUrl prints it: a scheme is needed; http(s) needs a host.
func AnyURL(raw string) (string, bool) {
	s, err := Parse(strings.TrimSpace(raw))
	if err != nil || s.Scheme == "" {
		return "", false
	}
	if s.Scheme == schemeHTTP || s.Scheme == schemeHTTPS {
		if s.Hostname() == "" {
			return "", false
		}
	}
	if _, err := s.Port(); err != nil {
		return "", false
	}
	return s.normal(), true
}

func (s Split) normal() string {
	out := s.Scheme + ":"
	if s.Netloc != "" || s.Scheme == schemeHTTP || s.Scheme == schemeHTTPS {
		host := s.hostport()
		at := strings.LastIndexByte(s.Netloc, '@')
		user := ""
		if at >= 0 {
			user = s.Netloc[:at+1]
		}
		lower := strings.ToLower(host)
		if p, _ := s.Port(); (s.Scheme == schemeHTTP && p == 80) || (s.Scheme == schemeHTTPS && p == 443) {
			lower = lower[:strings.LastIndexByte(lower, ':')]
		}
		out += "//" + user + lower
		if s.Path == "" && (s.Scheme == schemeHTTP || s.Scheme == schemeHTTPS) {
			out += "/"
		}
	}
	out += s.Path
	if s.Query != "" {
		out += "?" + s.Query
	}
	if s.Fragment != "" {
		out += "#" + s.Fragment
	}
	return out
}
