package signin

import (
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/store"
)

func TestAScopeTheClientDidNotRegisterIsNamed(t *testing.T) {
	registered := "read write"
	c := &ClientInfo{Scope: &registered}
	if got := unregisteredScope(c, "read admin"); got != "admin" {
		t.Fatalf("%q", got)
	}
	if got := unregisteredScope(c, "write read"); got != "" {
		t.Fatalf("%q", got)
	}
	if got := unregisteredScope(&ClientInfo{}, "read"); got != "read" {
		t.Fatalf("a client without scopes may use %q", got)
	}
}

func TestRandomHexIsHexOfTheBytesAskedFor(t *testing.T) {
	a, b := randomHex(32), randomHex(32)
	if raw, err := hex.DecodeString(a); err != nil || len(raw) != 32 || a == b {
		t.Fatalf("%q %q", a, b)
	}
}

func TestARegistrationWithAFieldOfTheWrongTypeSaysWhichOne(t *testing.T) {
	_, _, problem := readRegistration([]byte(`{"redirect_uris": ["https://app.example/cb"], "client_name": 5}`))
	if problem != "client_name: Input should be a valid string" {
		t.Fatalf("%q", problem)
	}
}

func TestPyListIsAListAsPythonPrintsIt(t *testing.T) {
	if got := pyList([]string{"authorization_code", "refresh_token"}); got != "['authorization_code', 'refresh_token']" {
		t.Fatalf("%q", got)
	}
}

func TestTransportErrorsAreNamedAsThePythonServiceNamesThem(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: "idp.example", IsTimeout: true}
	for err, want := range map[error]string{
		timeout: "TimeoutException",
		errors.New("dial tcp 127.0.0.1:1: connect: connection refused"): "ConnectError",
		errors.New("lookup idp.example: no such host"):                  "ConnectError",
		errors.New("HTTPStatusError"):                                   "HTTPStatusError",
		errors.New("JSONDecodeError"):                                   "JSONDecodeError",
		errors.New("tls: bad certificate"):                              "HTTPError",
	} {
		if got := kind(err); got != want {
			t.Errorf("kind(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestAnErrorIsLoggedByItsKindNeverItsText(t *testing.T) {
	rejected := &Rejected{Msg: "Wrong user name or password."}
	oidc := oidcErr("%s sent an unreadable ID token.", "Keycloak")
	if rejected.Error() != "Wrong user name or password." || oidc.Error() != "Keycloak sent an unreadable ID token." {
		t.Fatalf("%v %v", rejected, oidc)
	}
	for err, want := range map[error]string{
		rejected:                       "LoginRejected",
		oidc:                           "OidcError",
		errors.New("ada's key is bad"): kindError,
	} {
		if got := errKind(err); got != want || strings.Contains(got, "ada") {
			t.Errorf("errKind(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestAFailedCheckThatCouldNotReachTheAppIsNoAttempt(t *testing.T) {
	s, err := store.Open(t.TempDir(), "secret")
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{BaseURL: "https://sesamcp.example", Store: s, TokenPrefix: "smcp_"})
	if err := s.Put("pending", "id", pending{ClientID: "client"}, pendingTTL); err != nil {
		t.Fatal(err)
	}
	if !p.attempt("id", "pending") {
		t.Fatal("the first attempt was refused")
	}
	p.uncount("id", "pending")
	var pend pending
	if !s.Get("pending", "id", &pend) || pend.Attempts != 0 || pend.ClientID != "client" {
		t.Fatalf("%+v", pend)
	}
}

func TestAFailedUserInfoIsNamedAsHttpxNamesIt(t *testing.T) {
	cases := map[string]error{
		"JSONDecodeError": errors.New("oidc: failed to decode userinfo: unexpected end"),
		"HTTPStatusError": errors.New("404 Not Found: no such page"),
		"ConnectError":    errors.New("dial tcp: connection refused"),
	}
	for want, err := range cases {
		if got := infoKind(err); got != want {
			t.Errorf("%v: got %s, want %s", err, got, want)
		}
	}
	if got := infoKind(errors.New("500 Internal Server Error")); got != "HTTPStatusError" {
		t.Errorf("%s", got)
	}
}
