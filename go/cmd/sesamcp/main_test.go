package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/marceltov/sesamcp/go/internal/login"
	"github.com/marceltov/sesamcp/go/internal/service"
)

// typed makes text what is typed on stdin, without a terminal, and gives back what was printed on stdout and on stderr.
func typed(t *testing.T, text string) func() (string, string) {
	t.Helper()
	ttyPath = filepath.Join(t.TempDir(), "no-tty")
	in, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	errs, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = in, out, errs
	stdinOnce, stdinReader = sync.Once{}, nil
	t.Cleanup(func() {
		os.Stdin, os.Stdout, os.Stderr = stdin, stdout, stderr
		ttyPath = "/dev/tty"
	})
	read := func(f *os.File) string {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return func() (string, string) { return read(out), read(errs) }
}

func TestHashPrintsTheArgon2idHashOfThePasswordTypedTwice(t *testing.T) {
	printed := typed(t, "correct horse\ncorrect horse\n")
	code := hash()
	hashed, complaints := printed()
	if code != 0 {
		t.Fatalf("hash exited with %d: %s", code, complaints)
	}
	hashed = strings.TrimSuffix(hashed, "\n")
	if complaints != "Password: Again: " {
		t.Fatalf("prompted %q", complaints)
	}
	if !strings.HasPrefix(hashed, "$argon2id$") || !login.VerifyPassword(hashed, "correct horse") {
		t.Fatalf("not a hash of the password: %q", hashed)
	}
}

func TestHashRefusesPasswordsThatDiffer(t *testing.T) {
	printed := typed(t, "one\nother\n")
	code := hash()
	if _, complaints := printed(); code != 1 || !strings.Contains(complaints, "sesamcp: the passwords differ") {
		t.Fatalf("%d %q", code, complaints)
	}
}

func TestHashRefusesAnEmptyPassword(t *testing.T) {
	printed := typed(t, "\n")
	code := hash()
	if _, complaints := printed(); code != 1 || !strings.Contains(complaints, "sesamcp: the password is empty") {
		t.Fatalf("%d %q", code, complaints)
	}
}

func TestHashWithNothingTypedSaysNoPasswordWasGiven(t *testing.T) {
	printed := typed(t, "")
	code := hash()
	if _, complaints := printed(); code != 1 || !strings.Contains(complaints, "sesamcp: no password given") {
		t.Fatalf("%d %q", code, complaints)
	}
}

func TestReadLineTakesALastLineWithoutItsNewline(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "line")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("secret\r"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if got, err := readLine(f); err != nil || got != "secret" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestNoEchoLeavesAFileThatIsNoTerminalAsItIs(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "file")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	noEcho(f)()
	if _, err := f.WriteString("still writable"); err != nil {
		t.Fatal(err)
	}
}

// serving starts a stand-in of the running service whose /health answers status, on the port MCP_PORT names.
func serving(t *testing.T, status int) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(s.Close)
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_PORT", port)
}

func TestVersionPrintsTheVersionTheBinaryWasBuiltWith(t *testing.T) {
	printed := typed(t, "")
	before := service.Version
	service.Version = "1.2.3"
	t.Cleanup(func() { service.Version = before })
	if code := version(); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if out, _ := printed(); out != "1.2.3\n" {
		t.Fatalf("printed %q", out)
	}
}

func TestVersionAndDashDashVersionAreCommands(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		printed := typed(t, "")
		if code, ran := command([]string{arg}); !ran || code != 0 {
			t.Fatalf("%s: ran %v, exit code %d", arg, ran, code)
		}
		if out, _ := printed(); strings.TrimSpace(out) != service.Version {
			t.Fatalf("%s printed %q", arg, out)
		}
	}
}

func TestHashIsACommand(t *testing.T) {
	typed(t, "pw\npw\n")
	if code, ran := command([]string{"hash"}); !ran || code != 0 {
		t.Fatalf("ran %v, exit code %d", ran, code)
	}
}

func TestCheckWithoutAFileSaysHowToUseIt(t *testing.T) {
	printed := typed(t, "")
	if code, ran := command([]string{"check"}); !ran || code != 2 {
		t.Fatalf("ran %v, exit code %d", ran, code)
	}
	if _, errs := printed(); !strings.Contains(errs, "usage: sesamcp check <config.yaml>") {
		t.Fatalf("printed %q", errs)
	}
}

func TestCheckIsACommand(t *testing.T) {
	typed(t, "")
	if code, ran := command([]string{"check", filepath.Join(t.TempDir(), "missing.yaml")}); !ran || code != 1 {
		t.Fatalf("ran %v, exit code %d", ran, code)
	}
}

func TestHealthcheckIsACommand(t *testing.T) {
	typed(t, "")
	t.Setenv("MCP_PORT", "1")
	if code, ran := command([]string{"healthcheck"}); !ran || code != 1 {
		t.Fatalf("ran %v, exit code %d", ran, code)
	}
}

func TestNoCommandMeansTheService(t *testing.T) {
	cases := [][]string{nil, []string{"serve"}, []string{"version", "x"}}
	for _, args := range cases {
		_, ran := command(args)
		if ran {
			t.Fatalf("%q ran a command", args)
		}
	}
}

func TestHealthcheckPassesWhenTheServiceIsHealthy(t *testing.T) {
	serving(t, http.StatusOK)
	if code := healthcheck(); code != 0 {
		t.Fatalf("exited with %d", code)
	}
}

func TestHealthcheckFailsWhenTheServiceIsUnhealthy(t *testing.T) {
	serving(t, http.StatusServiceUnavailable)
	if code := healthcheck(); code != 1 {
		t.Fatalf("exited with %d", code)
	}
}

func TestHealthcheckFailsWhenNothingAnswers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	t.Setenv("MCP_PORT", port)
	if code := healthcheck(); code != 1 {
		t.Fatalf("exited with %d", code)
	}
}

func TestTheLogHandlerKeepsNoAttributesOrGroups(t *testing.T) {
	var out strings.Builder
	h := &handler{mu: &sync.Mutex{}, out: &out, level: slog.LevelInfo}
	log := slog.New(h.WithAttrs([]slog.Attr{slog.String("secret", "x")}).WithGroup("g"))
	log.Info("hello", "user", "ada")
	line := strings.TrimSpace(out.String())
	if !strings.HasSuffix(line, " INFO sesamcp: hello") {
		t.Fatalf("%q", line)
	}
	if h.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("debug is logged at info")
	}
}
