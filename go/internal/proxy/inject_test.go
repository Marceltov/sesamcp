package proxy

import "testing"

func TestTheHouseRulesFollowTheAppsOwn(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","instructions":"Own.","serverInfo":{"name":"ü"}}}`
	got := string(Inject([]byte(body), "application/json", "House rules."))
	want := `{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "instructions": "Own.\n\nHouse rules.", "serverInfo": {"name": "ü"}}}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestAnEventStreamIsRewrittenLineByLine(t *testing.T) {
	body := "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"x\"}}\r\n\r\n"
	got := string(Inject([]byte(body), "text/event-stream; charset=utf-8", "R"))
	want := "event: message\r\ndata: {\"jsonrpc\": \"2.0\", \"id\": 1, \"result\": {\"protocolVersion\": \"x\", \"instructions\": \"R\"}}\r\n\r\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestAnythingElseIsLeftAlone(t *testing.T) {
	for _, body := range []string{`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`, `not json`, `[1, 2]`} {
		if got := string(Inject([]byte(body), "application/json", "R")); got != body {
			t.Errorf("%s became %s", body, got)
		}
	}
}

func TestOnlyValidJSONRPCIsAnInitialize(t *testing.T) {
	if !isInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)) {
		t.Error("an initialize request was not recognized")
	}
	for _, body := range []string{`{"method":"initialize"}`, `[{"jsonrpc":"2.0","id":1,"method":"initialize"}]`, `{"jsonrpc":"2.0","method":"x"}`} {
		if isInitialize([]byte(body)) {
			t.Errorf("%s was taken for an initialize request", body)
		}
	}
}
