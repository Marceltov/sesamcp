package login

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/config"
)

func TestAHashedPasswordIsVerifiedAndAnotherOneIsNot(t *testing.T) {
	hashed := HashPassword("correct horse")
	if !VerifyPassword(hashed, "correct horse") {
		t.Fatal("the password does not match its own hash")
	}
	if VerifyPassword(hashed, "battery staple") {
		t.Fatal("another password matches")
	}
	if HashPassword("correct horse") == hashed {
		t.Fatal("two hashes of one password are the same: no salt")
	}
}

func TestARequestToNothingIsAConnectErrorThatSaysOnlyItsKind(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + l.Addr().String() + "/login"
	l.Close()
	s := &Service{Config: &config.Service{}, Client: &http.Client{}}
	_, err = s.send(context.Background(), &config.HTTPRequest{Method: http.MethodPost, URL: url}, nil)
	kind, ok := err.(interface{ Kind() string })
	if !ok || kind.Kind() != "ConnectError" || err.Error() != "ConnectError" {
		t.Fatalf("%v", err)
	}
}
