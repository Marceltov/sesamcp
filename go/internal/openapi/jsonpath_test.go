package openapi

import (
	"testing"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

func values(t *testing.T, path string, doc any) []string {
	t.Helper()
	steps, err := compilePath(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var out []string
	for _, m := range find(steps, doc) {
		out = append(out, string(jsonv.Marshal(m.value)))
	}
	return out
}

func pathDoc() any {
	doc, _ := jsonv.Decode([]byte(`{"items":[{"name":"a","n":1,"on":true},{"name":"b","n":2,"on":false},{"name":"c","n":3,"tag":null}],
		"inner":{"name":"d"}}`))
	return doc
}

func TestARecursiveDescentFindsEveryNameAtAnyDepth(t *testing.T) {
	got := values(t, "$..name", pathDoc())
	if want := `["a" "b" "c" "d"]`; jsonList(got) != want {
		t.Fatalf("%s", jsonList(got))
	}
	if got := values(t, "$..[0].name", pathDoc()); jsonList(got) != `["a"]` {
		t.Fatalf("%s", jsonList(got))
	}
	if got := values(t, "$.inner..*", pathDoc()); jsonList(got) != `["d"]` {
		t.Fatalf("%s", jsonList(got))
	}
}

func TestAFilterComparesNumbersAndStringsInOrder(t *testing.T) {
	cases := map[string]string{
		"$.items[?(@.n < 2)].name":         `["a"]`,
		"$.items[?(@.n <= 2)].name":        `["a" "b"]`,
		"$.items[?(@.n > 2)].name":         `["c"]`,
		"$.items[?(@.n >= 2)].name":        `["b" "c"]`,
		"$.items[?(@.name >= 'b')].name":   `["b" "c"]`,
		"$.items[?(@.n == 1)].name":        `["a"]`,
		"$.items[?(@.on == true)].name":    `["a"]`,
		"$.items[?(@.on == false)].name":   `["b"]`,
		"$.items[?(@.tag == null)].name":   `["c"]`,
		"$.items[?(@.name < 2)].name":      `[]`,
		"$.items[?(@.missing < 2)].name":   `[]`,
		"$.items[0,-1,7].name":             `["a" "c"]`,
		"$.inner['name','missing']":        `["d"]`,
		"$.items[?(!(@.n > 1))].name":      `["a"]`,
		"$.items[?(@.n > 1 && @.n < 3)].n": `[2]`,
	}
	for path, want := range cases {
		if got := jsonList(values(t, path, pathDoc())); got != want {
			t.Errorf("%s: got %s, want %s", path, got, want)
		}
	}
}

func TestAPathItCannotReadIsAnError(t *testing.T) {
	for _, path := range []string{"items", "$..", "$.items[?(@.n == nope)]", "$.items[?(@.n == 1]"} {
		_, err := compilePath(path)
		if err == nil || err.Error() == "" {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func jsonList(l []string) string {
	out := "["
	for i, s := range l {
		if i > 0 {
			out += " "
		}
		out += s
	}
	return out + "]"
}
