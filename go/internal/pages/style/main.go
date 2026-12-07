// Prints the page design as JSON (the stylesheet, the variables a theme may set, the icons), for the conformance suite's test
// that every language shows the same pages (conformance/test_style.py). Not part of the image.
package main

import (
	"encoding/json"
	"os"
	"sort"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

func main() {
	variables := make([]string, 0, len(pages.ThemeVariables))
	for name := range pages.ThemeVariables {
		variables = append(variables, name)
	}
	sort.Strings(variables)
	icons := map[string]string{}
	for _, name := range pages.Icons() {
		icons[name] = pages.Icon(name)
	}
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	if err := out.Encode([]any{pages.Style, variables, icons}); err != nil {
		os.Exit(1)
	}
}
