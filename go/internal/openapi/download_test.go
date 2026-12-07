package openapi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

func TestOnlyPublicAddressesAreDownloadedFrom(t *testing.T) {
	d := &Downloader{}
	for address, want := range map[string]bool{"93.184.216.34": true, "127.0.0.1": false, "10.1.2.3": false, "169.254.169.254": false,
		"::ffff:127.0.0.1": false, "2606:4700::1": true, "fe80::1%eth0": false, "fc00::1": false} {
		if got := d.Allowed(address); got != want {
			t.Errorf("%s: got %v", address, got)
		}
	}
	d.Private = true
	if !d.Allowed("10.1.2.3") || d.Allowed("127.0.0.1") {
		t.Error("fetch_private allows private addresses, never this machine")
	}
}

func TestAURLIsCheckedBeforeAnythingIsResolved(t *testing.T) {
	d := &Downloader{Hosts: []string{"files.example"}, Limit: 10, Resolve: func(context.Context, string) ([]string, error) {
		t.Fatal("resolved")
		return nil, nil
	}}
	for _, u := range []string{"http://files.example/a", "https://other.example/a", "https://files.example:8443/a", "https://someone@files.example/a"} {
		if _, _, err := d.Get(context.Background(), u); err == nil || !strings.Contains(err.Error(), "url must be https on one of: files.example.") {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestBase64IsChecked(t *testing.T) {
	for content, says := range map[string]string{"!!!!": "not valid base64", "YWJj": "", "YWJjZGVmZ2hpamtsbW5vcA==": "over this server's limit"} {
		args := jsonv.Of("filename", "a.txt", "content_base64", content)
		file, err := FileOf(context.Background(), args, 10, nil)
		switch {
		case says == "" && (err != nil || string(file.Data) != "abc"):
			t.Errorf("%s: %v", content, err)
		case says != "" && (err == nil || !strings.Contains(err.Error(), says)):
			t.Errorf("%s: %v", content, err)
		}
		if args.Len() != 0 {
			t.Errorf("%s: the file's inputs stayed in the arguments", content)
		}
	}
}

func TestAPinnedClientConnectsToItsAddressWhateverTheURLNames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer server.Close()
	client := pinnedClient("files.example", server.Listener.Addr().String())
	resp, err := client.Get("http://files.example/a")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("the redirect was followed: %d", resp.StatusCode)
	}
}

func TestADownloadIsReadWithinTheLimitAndNamed(t *testing.T) {
	d := &Downloader{Limit: 4}
	answer := func(status int, body string, header http.Header) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: header}
	}
	if data, err := d.read(answer(http.StatusOK, "abcd", http.Header{})); err != nil || string(data) != "abcd" {
		t.Fatalf("%q %v", data, err)
	}
	refusals := map[string]*http.Response{
		"limit of 4 bytes":               answer(http.StatusOK, "abcde", http.Header{}),
		"HTTP 404.":                      answer(http.StatusNotFound, "", http.Header{}),
		"HTTP 302 (redirects are not fo": answer(http.StatusFound, "", http.Header{"Location": {"/x"}}),
	}
	for says, resp := range refusals {
		if _, err := d.read(resp); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
	}
	u, _ := url.Parse("https://files.example/dir/report%20one.pdf")
	if got := downloadName(answer(http.StatusOK, "", http.Header{}), u); got != "report one.pdf" {
		t.Errorf("%q", got)
	}
	named := answer(http.StatusOK, "", http.Header{"Content-Disposition": {`attachment; filename="given.txt"`}})
	if got := downloadName(named, u); got != "given.txt" {
		t.Errorf("%q", got)
	}
	root, _ := url.Parse("https://files.example/")
	if got := downloadName(answer(http.StatusOK, "", http.Header{}), root); got != "download" {
		t.Errorf("%q", got)
	}
}

type timeoutError struct{}

func (timeoutError) Error() string { return "timeout" }
func (timeoutError) Timeout() bool { return true }

func TestAFailedDownloadIsNamedAsHttpxNamesIt(t *testing.T) {
	cases := map[string]error{
		"ConnectTimeout": timeoutError{},
		"ConnectError":   &net.OpError{Op: "dial", Err: errors.New("refused")},
		"ReadError":      errors.New("reset"),
	}
	for want, err := range cases {
		if got := kindOf(err); got != want {
			t.Errorf("%v: got %s, want %s", err, got, want)
		}
	}
}
