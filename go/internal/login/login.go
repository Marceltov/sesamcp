// Package login is what the config makes of a sign-in (login.py): how the form is checked (users, upstream, exchange,
// verify), who a provider or the app signed in, the credential made and made again, revoke, and a raw token passed on.
// Passwords and tokens from the form are never logged.
package login

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/signin"
)

const (
	maxClientName = 64 // a client names itself; apps limit what a key may be called
	// TokenPrefix starts every code and token the service issues.
	TokenPrefix = "sesamcp_"
	// Account is who signed in, where each sign-in gets a key of its own. No placeholder's name.
	Account = "@account"
	// Renewable marks a grant whose credential login.oidc.credential made with renew on.
	Renewable = "@renew"
	expires   = "@expires"
	refresh   = "@refresh"
	// keyUser is the user name: the users form's field, and the key its grant carries.
	keyUser = "user"
	// WrongUserOrPassword is the one answer to a wrong user name or password.
	WrongUserOrPassword = "Wrong user name or password."
)

var initialize = []byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18",` +
	`"capabilities":{},"clientInfo":{"name":"sesamcp","version":"login-check"}}}`)

// Service is the config's sign-in, with the client its requests go out with.
type Service struct {
	Config *config.Service
	Secret string
	Client *http.Client
	keep   map[string]bool
	log    *slog.Logger
}

// New makes the sign-in of a config.
func New(c *config.Service, secret string, client *http.Client) *Service {
	return &Service{Config: c, Secret: secret, Client: client, keep: c.GrantVariables(), log: slog.Default()}
}

// HeadersFor is the headers every request to the app carries for this grant: upstream_headers with vars derived.
func (s *Service) HeadersFor(grant signin.Grant) ([][2]string, error) {
	vars, err := config.ComputeVars(s.Config.Vars, grant)
	if err != nil {
		return nil, err
	}
	out := make([][2]string, 0, len(s.Config.UpstreamHeaders))
	for _, h := range s.Config.UpstreamHeaders {
		v, err := config.Render(h.Value, vars)
		if err != nil {
			return nil, err
		}
		if v, err = header(v); err != nil {
			return nil, err
		}
		out = append(out, [2]string{strings.ToLower(h.Key), v})
	}
	return out, nil
}

func (s *Service) trimmed(values map[string]string) signin.Grant {
	out := signin.Grant{}
	for k, v := range values {
		if s.keep[k] {
			out[k] = v
		}
	}
	return out
}

func (s *Service) account(names []string) signin.Grant {
	named := false
	for i, n := range names {
		names[i] = strings.ToLower(strings.TrimSpace(n))
		named = named || names[i] != ""
	}
	if s.Secret == "" || !named {
		return nil
	}
	m := hmac.New(sha256.New, []byte(s.Secret))
	m.Write([]byte("account\x00" + strings.Join(names, "\x00")))
	return signin.Grant{Account: hex.EncodeToString(m.Sum(nil))}
}

// formValues is the form's values by field; text fields are trimmed (a pasted code), passwords never are.
func (s *Service) formValues(form map[string]string) map[string]string {
	out := map[string]string{}
	for _, f := range s.Config.Fields {
		v := form[f.Name]
		trim := f.Type != "password"
		if f.Trim != nil {
			trim = *f.Trim
		}
		if trim {
			v = strings.TrimSpace(v)
		}
		out[f.Name] = v
	}
	return out
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// said is the app's own words for a refusal.
func (s *Service) said(a *answer, paths []string) string {
	data, ok := a.data()
	if !ok {
		return ""
	}
	for _, path := range paths {
		v, found := config.Pick(data, path)
		if !found {
			continue
		}
		text := ""
		switch t := v.(type) {
		case string:
			text = t
		case []any:
			parts := make([]string, 0, len(t))
			all := true
			for _, x := range t {
				xs, isText := x.(string)
				all = all && isText
				parts = append(parts, xs)
			}
			if !all {
				continue
			}
			text = strings.Join(parts, " ")
		default:
			continue
		}
		if strings.TrimSpace(text) != "" {
			return s.Config.ServiceName + ": " + clip(strings.TrimSpace(text), 300)
		}
	}
	return ""
}

func pyStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "True"
		}
		return "False"
	case nil:
		return "None"
	}
	b, _ := marshal(v)
	return string(b)
}

func (s *Service) refusal(a *answer, field string, reason []string) string {
	if m, ok := s.codeMessage(a, field); ok {
		return m
	}
	if m, ok := s.Config.Messages.Get(strconv.Itoa(a.status)); ok {
		return m
	}
	if said := s.said(a, reason); said != "" {
		return said
	}
	return fmt.Sprintf("The login was refused (HTTP %d).", a.status)
}

// codeMessage is the config's message for the code the answer has at field, if it has one for it.
func (s *Service) codeMessage(a *answer, field string) (string, bool) {
	if field == "" {
		return "", false
	}
	data, ok := a.data()
	if !ok {
		return "", false
	}
	code, found := config.Pick(data, field)
	if !found || code == nil {
		return "", false
	}
	return s.Config.Messages.Get(pyStr(code))
}

// Hooks is the sign-in of the config.
func (s *Service) Hooks() signin.Hooks {
	c := s.Config
	var h signin.Hooks
	if c.Login.App != nil {
		h.CheckIdentity, h.Renew = s.app()
	} else if c.Login.Oidc != nil {
		h.CheckIdentity, h.Remint = s.identity()
		h.Link = c.Login.Oidc.Link
	}
	if c.Login.FormKind() != "" {
		h.CheckLogin = s.checkForm()
	}
	if c.Revoke != nil {
		h.OnRevoke = s.revoke(c.RevokeNeeds())
	}
	if c.StaticTokens != "" {
		variable := c.StaticTokens
		h.VerifyStatic = func(token string) signin.Grant {
			token = strings.TrimSpace(strings.TrimPrefix(token, "Bearer "))
			if token == "" {
				return nil
			}
			return signin.Grant{variable: token} // the upstream decides whether it's valid
		}
	}
	return h
}

// revoke is the config's revoke request, for a grant that has every name it needs.
func (s *Service) revoke(needed map[string]bool) func(context.Context, signin.Grant) error {
	c := s.Config
	return func(ctx context.Context, grant signin.Grant) error {
		if !hasAll(grant, needed) {
			return nil // a pasted key has no id to revoke: it stays the person's
		}
		vars, err := config.ComputeVars(c.Vars, grant)
		if err != nil {
			return err
		}
		_, err = s.send(ctx, c.Revoke, vars)
		return err
	}
}

// hasAll is whether the grant has every one of the names.
func hasAll(grant signin.Grant, names map[string]bool) bool {
	for n := range names {
		if _, ok := grant[n]; !ok {
			return false
		}
	}
	return true
}
