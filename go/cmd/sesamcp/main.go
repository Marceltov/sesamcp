// The sesamcp command (cli.py): serve the config file's service, `sesamcp check <file>`, `sesamcp hash`, `sesamcp version`,
// and `sesamcp healthcheck`, the image's HEALTHCHECK (a scratch image has no shell or curl).
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/login"
	"github.com/marceltov/sesamcp/go/internal/service"
)

func environ() map[string]string {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	return env
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "sesamcp: %s\n", err)
	return 1
}

// check loads a config the way the service does (with this environment).
func check(path string) int {
	s, err := config.LoadService(path, environ())
	if err != nil {
		return fail(err)
	}
	mode := "proxy"
	if s.OpenAPI != nil {
		mode = "openapi"
	}
	fmt.Printf("%s: ok (%s mode, %s, sign-in: %s)\n", path, mode, s.ServiceName, strings.Join(s.Login.Ways(), " + "))
	return 0
}

// hash reads a password twice without echo and prints its argon2id hash.
func hash() int {
	password, err := readPassword("Password: ")
	if err != nil {
		return fail(err)
	}
	if password == "" {
		return fail(errors.New("the password is empty"))
	}
	again, err := readPassword("Again: ")
	if err != nil {
		return fail(err)
	}
	if again != password {
		return fail(errors.New("the passwords differ"))
	}
	fmt.Println(login.HashPassword(password))
	return 0
}

// leaveEcho leaves the terminal's echo as it is, and gives back what does nothing.
func leaveEcho(*os.File) func() { return func() {} }

// ttyPath is the terminal a password is read from.
var ttyPath = "/dev/tty"

func readPassword(prompt string) (string, error) {
	tty, err := os.OpenFile(ttyPath, os.O_RDWR, 0)
	if err != nil {
		// no terminal: the password comes on stdin, as getpass falls back to
		fmt.Fprint(os.Stderr, prompt)
		return readLine(os.Stdin)
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	restore := noEcho(tty)
	line, err := readLine(tty)
	restore()
	fmt.Fprintln(tty)
	return line, err
}

var stdinReader *bufio.Reader
var stdinOnce sync.Once

func readLine(f *os.File) (string, error) {
	var r *bufio.Reader
	if f == os.Stdin {
		stdinOnce.Do(func() { stdinReader = bufio.NewReader(os.Stdin) })
		r = stdinReader
	} else {
		r = bufio.NewReader(f)
	}
	line, err := r.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		if errors.Is(err, io.EOF) {
			return "", errors.New("no password given")
		}
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// version prints the version the binary was built with (APP_VERSION in the image), "dev" outside a release.
func version() int {
	fmt.Println(service.Version)
	return 0
}

// healthcheck asks the running service's /health on this machine.
func healthcheck() int {
	port := strings.TrimSpace(os.Getenv("MCP_PORT"))
	if port == "" {
		port = "8081"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	r, err := client.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/health")
	if err != nil {
		fmt.Fprintln(os.Stderr, "sesamcp: the service does not answer")
		return 1
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "sesamcp: /health answered %d\n", r.StatusCode)
		return 1
	}
	return 0
}

// level is LOG_LEVEL, in Python's names or Go's.
func level(name string) slog.Level {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "DEBUG":
		return slog.LevelDebug
	case "WARNING", "WARN":
		return slog.LevelWarn
	case "ERROR", "CRITICAL", "FATAL":
		return slog.LevelError
	}
	return slog.LevelInfo
}

// handler writes "time LEVEL sesamcp: message", as the Python service logs.
type handler struct {
	mu    *sync.Mutex
	out   io.Writer
	level slog.Level
}

func (h *handler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }
func (h *handler) WithAttrs([]slog.Attr) slog.Handler           { return h }
func (h *handler) WithGroup(string) slog.Handler                { return h }
func (h *handler) Handle(_ context.Context, r slog.Record) error {
	name := map[slog.Level]string{slog.LevelDebug: "DEBUG", slog.LevelInfo: "INFO", slog.LevelWarn: "WARNING",
		slog.LevelError: "ERROR"}[r.Level]
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := fmt.Fprintf(h.out, "%s %s sesamcp: %s\n", r.Time.Format("2006-01-02 15:04:05,000"), name, r.Message)
	return err
}

func serve() int {
	log := slog.New(&handler{mu: &sync.Mutex{}, out: os.Stderr, level: level(os.Getenv("LOG_LEVEL"))})
	slog.SetDefault(log)
	env := environ()
	c, err := config.Load(env)
	if err != nil {
		return fail(err)
	}
	data := strings.TrimSpace(env["SESAMCP_DATA"])
	if data == "" {
		data = "/data/oauth"
	}
	s, err := service.New(c, data, env, log)
	if err != nil {
		return fail(fmt.Errorf("the store in %s can't be used: %w", data, errors.Unwrap(err)))
	}
	debug.FreeOSMemory() // what generating the tools needed and no longer does goes back now, not minutes later
	stop := make(chan struct{})
	if s.Store != nil {
		go s.Store.Sweeping(10*time.Minute, stop)
	}
	host := env["MCP_HOST"]
	if host == "" {
		host = "0.0.0.0"
	}
	server := &http.Server{Addr: net.JoinHostPort(host, fmt.Sprint(c.Port)), Handler: s.Handler,
		ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second, ErrorLog: nil}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fail(fmt.Errorf("can't listen on %s: %w", server.Addr, errors.Unwrap(err)))
	}
	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-done
		close(stop)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}()
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fail(err)
	}
	return 0
}

// command runs the subcommand the arguments name, and says whether they named one; with none the service runs.
func command(args []string) (code int, ran bool) {
	switch {
	case len(args) == 1 && args[0] == "hash":
		return hash(), true
	case len(args) >= 1 && args[0] == "check":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: sesamcp check <config.yaml>")
			return 2, true
		}
		return check(args[1]), true
	case len(args) == 1 && args[0] == "healthcheck":
		return healthcheck(), true
	case len(args) == 1 && (args[0] == "version" || args[0] == "--version"):
		return version(), true
	}
	return 0, false
}

func main() {
	if code, ran := command(os.Args[1:]); ran {
		os.Exit(code)
	}
	os.Exit(serve())
}
