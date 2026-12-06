package tools

import "testing"

func TestTitlesAreFastMCPs(t *testing.T) {
	for name, want := range map[string]string{"createPet": "Createpet", "search_tools": "Search Tools", "get-pet.by id__extra": "Get Pet.By Id  Extra",
		"abc1def": "Abc1Def", "x": "X"} {
		if got := Title(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestQuotesAreReprs(t *testing.T) {
	for s, want := range map[string]string{"nope": "'nope'", "it's": `"it's"`, `a'"b`: `'a\'"b'`} {
		if got := pyQuote(s); got != want {
			t.Errorf("%s: got %s, want %s", s, got, want)
		}
	}
}
