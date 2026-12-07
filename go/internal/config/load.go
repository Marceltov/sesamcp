package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/marceltov/sesamcp/go/internal/mail"
	"github.com/marceltov/sesamcp/go/internal/pages"
	"github.com/marceltov/sesamcp/go/internal/urls"
)

// Reading the config: the file, the environment it names, and what else the service is told.

// strerror is an OS error as Python's strerror says it.
func strerror(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		s := errno.Error()
		return strings.ToUpper(s[:1]) + s[1:]
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "No such file or directory"
	}
	return "cannot be read"
}

// LoadService reads and checks the config file.
func LoadService(path string, env map[string]string) (*Service, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, errorf("can't read the config file %s (SESAMCP_CONFIG): %s", path, strerror(err))
	}
	substituted, err := substitute(string(text), env)
	if err != nil {
		return nil, err
	}
	data, err := parseYAML([]byte(substituted))
	if err != nil {
		return nil, errorf("%s %s", path, err)
	}
	if data == nil {
		data = &Map{Values: map[string]any{}}
	}
	d := &decoder{base: filepath.Dir(path)}
	s := d.service(data)
	if len(d.errs) > 0 {
		return nil, errorf("%s: %s", path, strings.Join(d.errs, "; "))
	}
	if err := check(s); err != nil {
		return nil, err
	}
	return s, nil
}

// LoadProxyHops is how many proxies stand before the service (MCP_PROXY_HOPS).
func LoadProxyHops(env map[string]string) (int, error) {
	raw := strings.TrimSpace(env["MCP_PROXY_HOPS"])
	if raw == "" {
		raw = "1"
	}
	if len(raw) != 1 || raw[0] < '1' || raw[0] > '9' {
		return 0, errorf("MCP_PROXY_HOPS must be a number from 1 to 9, got %s", pages.PyRepr(raw))
	}
	return int(raw[0] - '0'), nil
}

func required(env map[string]string, name, why string) (string, error) {
	v := strings.TrimSpace(env[name])
	if v == "" {
		return "", errorf("%s is not set: %s", name, why)
	}
	return v, nil
}

// issuerProblem is the MCP SDK's validate_issuer_url: https, but http for localhost; no query, no fragment.
func issuerProblem(base string) string {
	u, ok := urls.HTTPURL(base)
	if !ok {
		return "Input should be a valid URL"
	}
	s, _ := urls.Parse(u)
	host := s.Hostname()
	if s.Scheme != "https" && host != "localhost" && !strings.HasPrefix(host, "127.0.0.1") {
		return "Issuer URL must be HTTPS"
	}
	if s.Fragment != "" {
		return "Issuer URL must not have a fragment"
	}
	if s.Query != "" {
		return "Issuer URL must not have a query string"
	}
	return ""
}

// Load is the whole configuration.
func Load(env map[string]string) (*Config, error) {
	base, err := required(env, "MCP_BASE_URL", "the proxy's public URL, which is also the OAuth issuer, e.g. https://mcp.example.com")
	if err != nil {
		return nil, err
	}
	base = strings.TrimRight(base, "/")
	if p := issuerProblem(base); p != "" {
		return nil, errorf("MCP_BASE_URL=%s is not a valid OAuth issuer (https, no query or fragment; plain http only for localhost): %s",
			pages.PyRepr(base), p)
	}
	secret, err := required(env, "MCP_OAUTH_SECRET", "it encrypts the stored logins; generate one with `openssl rand -hex 32`")
	if err != nil {
		return nil, err
	}
	rawPort := strings.TrimSpace(env["MCP_PORT"])
	if rawPort == "" {
		rawPort = "8081"
	}
	port, ok := pyInt(rawPort)
	if !ok {
		return nil, errorf("MCP_PORT must be an integer, got %s", pages.PyRepr(rawPort))
	}
	path := strings.TrimSpace(env["SESAMCP_CONFIG"])
	if path == "" {
		path = "/config/sesamcp.yaml"
	}
	s, err := LoadService(path, env)
	if err != nil {
		return nil, err
	}
	hops, err := LoadProxyHops(env)
	if err != nil {
		return nil, err
	}
	return &Config{Service: s, BaseURL: base, OAuthSecret: secret, Port: port, ProxyHops: hops}, nil
}

// pyInt is Python's int() of a text: an optional sign, digits and single underscores between them.
func pyInt(s string) (int, bool) {
	neg := false
	if s != "" && (s[0] == '+' || s[0] == '-') {
		neg, s = s[0] == '-', s[1:]
	}
	if s == "" || s[0] == '_' || s[len(s)-1] == '_' || strings.Contains(s, "__") {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c == '_' {
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n > 1<<31 {
			return 0, false
		}
	}
	if neg {
		n = -n
	}
	return n, true
}

// mimeTypes are the image types a logo may have, by extension, as Python's mimetypes knows them.
var mimeTypes = map[string]string{
	".svg": "image/svg+xml", ".png": "image/png", ".jpg": mimeJPEG, ".jpeg": mimeJPEG, ".jpe": mimeJPEG,
	".gif": "image/gif", ".webp": "image/webp", ".ico": "image/vnd.microsoft.icon", ".bmp": "image/bmp",
	".avif": "image/avif", ".tif": "image/tiff", ".tiff": "image/tiff", ".heic": "image/heic", ".heif": "image/heif",
}

func readLogo(path string) (string, error) {
	kind := mimeTypes[strings.ToLower(filepath.Ext(path))]
	if kind == "" {
		return "", fmt.Errorf("logo %s is not an image file (.svg, .png, …)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("can't read the logo %s: %s", path, strerror(err))
	}
	return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(data), nil
}

// CheckMail is the email section's own checks, shared with the sign-in.
func CheckMail(e *Email) error {
	if len(e.Allowed) == 0 {
		return errors.New("allowed is empty: nobody could sign in")
	}
	for _, a := range e.Allowed {
		if mail.AllowedEntry(a) == "" {
			return fmt.Errorf("allowed: %s is no address and no @domain", pages.PyRepr(a))
		}
	}
	if err := mail.CheckFrom(e.Sender); err != nil {
		return err
	}
	_, err := mail.ParseSmtp(e.Smtp)
	return err
}
