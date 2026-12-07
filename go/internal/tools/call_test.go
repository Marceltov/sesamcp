package tools

import (
	"errors"
	"net"
	"testing"
)

type timeoutError struct{}

func (timeoutError) Error() string { return "i/o timeout" }
func (timeoutError) Timeout() bool { return true }

func TestAnUnreachableAppIsNamedAsHttpxNamesIt(t *testing.T) {
	cases := map[string]error{
		"ReadTimeout":         timeoutError{},
		"ConnectError":        &net.OpError{Op: "dial", Err: errors.New("connection refused")},
		"RemoteProtocolError": errors.New("EOF"),
	}
	for want, err := range cases {
		var ce *connError
		if !errors.As(connectionError(err), &ce) || ce.kind() != want || ce.Error() == "" || ce.Timeout() != (want == "ReadTimeout") {
			t.Errorf("%v: %+v", err, ce)
		}
	}
}
