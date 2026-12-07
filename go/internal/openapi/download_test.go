package openapi

import (
	"context"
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
