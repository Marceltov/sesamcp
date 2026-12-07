package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func companies() map[string]any {
	entry := func(id any, token string) any {
		return map[string]any{"company": map[string]any{"id": id}, "token": map[string]any{"token": token}}
	}
	return map[string]any{"data": []any{entry("A", "ta"), entry("B.1", "tb"), entry(json.Number("7"), "t7")}}
}

func TestTakePicksTheEntryWithTheValue(t *testing.T) {
	for path, want := range map[string]string{
		`data[company.id="B.1"].token.token`: "tb",
		`data[company.id="7"].token.token`:   "t7",
		`data.0.token.token`:                 "ta",
	} {
		v, found, many := Take(companies(), path)
		if !found || many || v != want {
			t.Fatalf("%s: %v %v %v", path, v, found, many)
		}
	}
}

func TestTakeRefusesNoneAndMoreThanOne(t *testing.T) {
	if _, found, many := Take(companies(), `data[company.id="C"].token`); found || many {
		t.Fatal("no entry matches, yet one was taken")
	}
	if _, found, _ := Take(companies(), `nope[company.id="A"]`); found {
		t.Fatal("a missing list was found")
	}
	twice := companies()
	twice["data"] = append(twice["data"].([]any), twice["data"].([]any)[0])
	if _, found, many := Take(twice, `data[company.id="A"].token`); found || !many {
		t.Fatal("two entries match, yet it was not refused as more than one")
	}
}

func TestATakePathWrittenWrongIsRefused(t *testing.T) {
	for _, path := range []string{`data[company.id=B]`, `data[x=""]`, `data["a"]`, `a]b`, `data[a="b"]x`} {
		if err := CheckTake(path); err == nil || !strings.Contains(err.Error(), `name[field="value"]`) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if err := CheckTake(`data[company.settings.custom_value1="Marcel Bruckner"].token.token`); err != nil {
		t.Fatal(err)
	}
}
