package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestARecordIsSealedAndComesBack(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put("tokens", "sesamcp_secret-token", map[string]string{"key": "key-ada"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if !s.Get("tokens", "sesamcp_secret-token", &got) || got["key"] != "key-ada" {
		t.Fatalf("got %v", got)
	}
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, _ error) error {
		if d.IsDir() {
			return nil
		}
		raw, _ := os.ReadFile(path)
		if strings.Contains(string(raw), "key-ada") || strings.Contains(path+string(raw), "secret-token") {
			t.Errorf("%s holds the value or the key in the clear", path)
		}
		return nil
	})
}

func TestAnotherSecretFindsNothing(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, strings.Repeat("a", 40))
	_ = s.Put("tokens", "k", "v", time.Hour)
	other, _ := Open(dir, strings.Repeat("b", 40))
	var got string
	if other.Get("tokens", "k", &got) {
		t.Fatal("a new secret still reads the old records")
	}
}

func TestAnEndedRecordIsGoneAndSwept(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, strings.Repeat("a", 40))
	_ = s.Put("codes", "k", "v", time.Minute)
	_ = s.Put("codes", "lasting", "v", time.Hour)
	s.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	var got string
	if s.Get("codes", "k", &got) {
		t.Fatal("an ended record was found")
	}
	s.Sweep()
	files, _ := filepath.Glob(filepath.Join(dir, "codes", "*"))
	if len(files) != 1 {
		t.Fatalf("after the sweep: %v", files)
	}
	s.Delete("codes", "lasting")
	if s.Get("codes", "lasting", &got) {
		t.Fatal("a deleted record was found")
	}
}

func TestATamperedRecordIsNotRead(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, strings.Repeat("a", 40))
	_ = s.Put("codes", "k", "v", time.Hour)
	files, _ := filepath.Glob(filepath.Join(dir, "codes", "*"))
	raw, _ := os.ReadFile(files[0])
	raw[len(raw)-1] ^= 1
	_ = os.WriteFile(files[0], raw, 0o600)
	var got string
	if s.Get("codes", "k", &got) {
		t.Fatal("a tampered record was read")
	}
}
