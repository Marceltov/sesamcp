package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

func TestItPrintsTheStylesheetTheThemeVariablesAndEveryIcon(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = out
	main()
	os.Stdout = stdout
	raw, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	var design []json.RawMessage
	if err := json.Unmarshal(raw, &design); err != nil || len(design) != 3 {
		t.Fatalf("%v: %s", err, raw)
	}
	var style string
	var variables []string
	var icons map[string]string
	if json.Unmarshal(design[0], &style) != nil || json.Unmarshal(design[1], &variables) != nil ||
		json.Unmarshal(design[2], &icons) != nil {
		t.Fatalf("not the design: %s", raw)
	}
	if style != pages.Style || len(variables) != len(pages.ThemeVariables) {
		t.Fatal("not the pages' stylesheet and variables")
	}
	for _, name := range pages.Icons() {
		if icons[name] != pages.Icon(name) {
			t.Fatalf("icon %s missing", name)
		}
	}
}
