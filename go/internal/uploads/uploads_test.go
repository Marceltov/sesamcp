package uploads

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func put(u *Uploads, url, body string) int {
	w := httptest.NewRecorder()
	u.Receive(w, httptest.NewRequest(http.MethodPut, url[strings.Index(url, Path):], strings.NewReader(body)))
	return w.Code
}

func TestAFileIsSentOnceAndTakenByItsOwnerOnly(t *testing.T) {
	u, err := Open(t.TempDir(), "https://sesam.example/", 100)
	if err != nil {
		t.Fatal(err)
	}
	made, err := u.Create("ada", "../a.txt", 3)
	if err != nil || !strings.HasPrefix(made.URL, "https://sesam.example/uploads/") || strings.Contains(made.URL, made.ID) {
		t.Fatal(made, err)
	}
	if code := put(u, made.URL, "abcd"); code != 400 {
		t.Errorf("a file of another size: %d", code)
	}
	if code := put(u, made.URL, "abc"); code != 201 {
		t.Errorf("the file: %d", code)
	}
	if code := put(u, made.URL, "abc"); code != 409 {
		t.Errorf("a second file: %d", code)
	}
	if _, err := u.Take("anna", []string{made.ID}); err == nil {
		t.Error("someone else took it")
	}
	taken, err := u.Take("ada", []string{made.ID})
	if err != nil || taken.Files[0].Filename != "a.txt" || taken.Files[0].Size != 3 {
		t.Fatal(taken, err)
	}
	taken.Done(true)
	if _, err := u.Take("ada", []string{made.ID}); err == nil {
		t.Error("a used upload was taken again")
	}
}

func TestWhatIsRefused(t *testing.T) {
	u, _ := Open(t.TempDir(), "https://sesam.example", 100)
	cases := []struct {
		name string
		size int64
		says string
	}{{"", -1, "filename"}, {"a", 0, "size"}, {"a", 101, "limit of 100 bytes"}}
	for _, c := range cases {
		if _, err := u.Create("ada", c.name, c.size); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if code := put(u, "https://sesam.example/uploads/nope", "x"); code != 404 {
		t.Errorf("an unknown token: %d", code)
	}
}
