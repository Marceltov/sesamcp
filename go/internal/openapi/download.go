package openapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// A file from a URL the model gave, as tools/upload.py's Fetcher downloads it. It is downloaded by this server, so it is checked twice:
// https on a host the operator listed, and an address of that host that is public. The connection goes to the address that was
// checked (a second DNS answer can't change it), redirects are not followed, and the person's credential stays here.

func prefixes(ranges ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ranges))
	for i, r := range ranges {
		out[i] = netip.MustParsePrefix(r)
	}
	return out
}

var private = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")

// This machine, link-local (a cloud's metadata), multicast, IPv6 that wraps an IPv4 address, and everything else that isn't the
// public internet.
var never = prefixes("0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0:0:0/96", "64:ff9b::/96",
	"64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fe80::/10", "fec0::/10", "ff00::/8")

// Downloader downloads from the hosts the operator listed, and from nowhere else.
type Downloader struct {
	Hosts   []string // lower-case
	Limit   int
	Private bool
	Resolve func(ctx context.Context, host string) ([]string, error)
}

// Allowed says whether an address may be downloaded from.
func (d *Downloader) Allowed(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	for _, n := range never {
		if n.Contains(ip) {
			return false
		}
	}
	if d.Private {
		return true
	}
	for _, n := range private {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

func (d *Downloader) resolve(ctx context.Context, host string) ([]string, error) {
	if d.Resolve != nil {
		return d.Resolve(ctx, host)
	}
	found, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	var out []string
	for _, a := range found {
		if s := a.IP.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, err
}

// Get is the file at the URL: its name and its bytes.
func (d *Downloader) Get(ctx context.Context, raw string) (string, []byte, error) {
	u, host, address, err := d.checked(ctx, raw)
	if err != nil {
		return "", nil, err
	}
	client := pinnedClient(host, net.JoinHostPort(address, "443"))
	defer client.CloseIdleConnections()
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	target := "https://" + host + path
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", nil, &ToolError{"The download failed: InvalidURL."}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, &ToolError{"The download failed: " + kindOf(err) + "."}
	}
	defer resp.Body.Close()
	data, err := d.read(resp)
	if err != nil {
		return "", nil, err
	}
	return downloadName(resp, u), data, nil
}

// checked is the URL, its host and the address to connect to, when it is https on an allowed host whose every address may
// be downloaded from.
func (d *Downloader) checked(ctx context.Context, raw string) (*url.URL, string, string, error) {
	u, err := url.Parse(raw)
	host := ""
	if err == nil {
		host = strings.ToLower(u.Hostname())
	}
	if err != nil || u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") || u.User != nil || !slices.Contains(d.Hosts, host) {
		hosts := slices.Clone(d.Hosts)
		slices.Sort(hosts)
		return nil, "", "", &ToolError{"url must be https on one of: " + strings.Join(hosts, ", ") + "."}
	}
	addresses, err := d.resolve(ctx, host)
	if err != nil {
		return nil, "", "", &ToolError{host + " could not be resolved."}
	}
	if len(addresses) == 0 || !all(addresses, d.Allowed) {
		return nil, "", "", &ToolError{host + " has an address this server does not download from (private or local)."}
	}
	return u, host, addresses[0], nil
}

// pinnedClient connects to that address only, whatever the host resolves to by then, and follows no redirect.
func pinnedClient(host, address string) *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
			},
			TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// read is the answer's body, if the answer is 200 and the body within the limit.
func (d *Downloader) read(resp *http.Response) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		moved := "."
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
			moved = " (redirects are not followed)."
		}
		return nil, &ToolError{fmt.Sprintf("The download failed: HTTP %d%s", resp.StatusCode, moved)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(d.Limit)+1))
	if err != nil {
		return nil, &ToolError{"The download failed: " + kindOf(err) + "."}
	}
	if len(data) > d.Limit {
		return nil, &ToolError{fmt.Sprintf("The file is over this server's limit of %d bytes.", d.Limit)}
	}
	return data, nil
}

// downloadName is the file's name: the answer's, or the URL path's last part, or "download".
func downloadName(resp *http.Response, u *url.URL) string {
	name := FilenameOf(resp.Header.Get("Content-Disposition"))
	if name == "" {
		p, _ := url.PathUnescape(u.EscapedPath())
		p = strings.TrimRight(p, "/")
		name = p[strings.LastIndex(p, "/")+1:]
	}
	if name == "" {
		name = "download"
	}
	return name
}

// kindOf names a failed download as httpx does.
func kindOf(err error) string {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "ConnectTimeout"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return "ConnectError"
	}
	return "ReadError"
}

func all[T any](xs []T, f func(T) bool) bool {
	for _, x := range xs {
		if !f(x) {
			return false
		}
	}
	return true
}
