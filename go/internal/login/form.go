package login

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/signin"
)

// How the form is checked: the users, the upstream, login.exchange and login.verify.

var unreachable = &signin.Rejected{Msg: "The service is unreachable, try again later."}

func (s *Service) checkUsers() func(context.Context, map[string]string, signin.Client) (signin.Grant, error) {
	users, _, _ := config.ParseUsers(*s.Config.Login.Users)
	return func(_ context.Context, form map[string]string, _ signin.Client) (signin.Grant, error) {
		name, password := strings.TrimSpace(form[keyUser]), form["password"]
		hash, known := users[name]
		if !known {
			hash = dummyHash
		}
		if !VerifyPassword(hash, password) || !known {
			return nil, &signin.Rejected{Msg: WrongUserOrPassword}
		}
		return signin.Grant{keyUser: name}, nil
	}
}

func (s *Service) checkUpstream() func(context.Context, map[string]string, signin.Client) (signin.Grant, error) {
	return func(ctx context.Context, form map[string]string, _ signin.Client) (signin.Grant, error) {
		values := s.formValues(form)
		headers, err := s.HeadersFor(values)
		if err != nil {
			return nil, err
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Config.Upstream, bytes.NewReader(initialize))
		if err != nil {
			return nil, unreachable
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		for _, h := range headers {
			r.Header[http.CanonicalHeaderKey(h[0])] = []string{h[1]}
		}
		resp, err := s.Client.Do(r)
		if err != nil {
			s.log.Warn("login check: the upstream is unreachable: " + kindOf(err))
			return nil, unreachable
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, &signin.Rejected{Msg: fmt.Sprintf("The service refused these credentials (HTTP %d).", resp.StatusCode)}
		}
		return s.trimmed(values), nil
	}
}

func (s *Service) ask(ctx context.Context, req *config.HTTPRequest, vars map[string]string, field string, reason []string) (*answer, error) {
	a, err := s.send(ctx, req, vars)
	if err != nil {
		var te *transportError
		if errors.As(err, &te) {
			s.log.Warn("login check: the login URL is unreachable: " + te.kind)
			return nil, unreachable
		}
		return nil, err
	}
	if !a.ok() {
		return nil, &signin.Rejected{Msg: s.refusal(a, field, reason)}
	}
	return a, nil
}

func (s *Service) checkForm() func(context.Context, map[string]string, signin.Client) (signin.Grant, error) {
	login := s.Config.Login
	switch login.FormKind() {
	case "users":
		return s.checkUsers()
	case "upstream":
		return s.checkUpstream()
	}
	verify, exchange := login.Verify, login.Exchange
	return func(ctx context.Context, form map[string]string, who signin.Client) (signin.Grant, error) {
		values := s.formValues(form)
		switch {
		case exchange == nil:
			return s.byKey(ctx, values)
		case verify == nil:
			return s.byExchange(ctx, values, who.Name)
		}
		return s.eitherWay(ctx, values, who.Name)
	}
}

// byKey is login.verify: the key the person pasted, checked with the app.
func (s *Service) byKey(ctx context.Context, values map[string]string) (signin.Grant, error) {
	verify := s.Config.Login.Verify
	if _, err := s.ask(ctx, &verify.Request, values, verify.Error, verify.Reason); err != nil {
		return nil, err
	}
	return s.trimmed(values), nil
}

// byExchange is login.exchange: its steps, each taking what the next one and the grant need from the answer.
func (s *Service) byExchange(ctx context.Context, values map[string]string, clientName string) (signin.Grant, error) {
	exchange := s.Config.Login.Exchange
	vars := map[string]string{}
	for k, v := range values {
		vars[k] = v
	}
	random := make([]byte, 2)
	_, _ = rand.Read(random)
	vars["client_name"] = clip(clientName, maxClientName)
	vars["date"] = time.Now().Format("2006-01-02")
	vars["random"] = hex.EncodeToString(random)
	for _, step := range exchange.Steps {
		if err := s.step(ctx, step, vars); err != nil {
			return nil, err
		}
	}
	out := s.trimmed(vars)
	var names []string
	fields := map[string]bool{}
	for _, f := range exchange.Fields {
		fields[f] = true
	}
	for _, f := range s.Config.Fields {
		if fields[f.Name] && f.Type != "password" {
			names = append(names, values[f.Name])
		}
	}
	for k, v := range s.account(names) {
		out[k] = v
	}
	return out, nil
}

// step is one of login.exchange's steps: its request, and what it takes from the answer into vars.
func (s *Service) step(ctx context.Context, step config.Step, vars map[string]string) error {
	exchange := s.Config.Login.Exchange
	a, err := s.ask(ctx, &step.Request, vars, exchange.Error, exchange.Reason)
	if err != nil {
		return err
	}
	data, _ := a.data()
	for _, take := range step.Take {
		v, found, many := config.Take(data, take.Value)
		if many {
			return &signin.Rejected{Msg: "The login answer holds more than one entry for " + pyRepr(take.Value) + "."}
		}
		text, ok := config.PyStr(v)
		if !found || !ok || text == "" {
			return &signin.Rejected{Msg: "The login answer holds no " + pyRepr(take.Value) + "."}
		}
		vars[take.Key] = text
	}
	return nil
}

// eitherWay is login.verify and login.exchange on one form: the fields the person filled say which one they meant.
func (s *Service) eitherWay(ctx context.Context, values map[string]string, clientName string) (signin.Grant, error) {
	verify, exchange := s.Config.Login.Verify, s.Config.Login.Exchange
	labels := map[string]string{}
	for _, f := range s.Config.Fields {
		labels[f.Name] = f.Label
	}
	key, password := filled(values, verify.Fields), filled(values, exchange.Fields)
	if key == password {
		return nil, &signin.Rejected{Msg: fmt.Sprintf("Fill in either %s, or %s.", labelled(labels, verify.Fields),
			labelled(labels, exchange.Fields))}
	}
	if key {
		if err := missing(values, labels, verify.Fields); err != nil {
			return nil, err
		}
		// only this way's values: the other way's empty fields are no part of the grant
		return s.byKey(ctx, only(values, verify.Fields))
	}
	optional := map[string]bool{}
	for _, n := range exchange.Optional {
		optional[n] = true
	}
	var needed []string
	for _, n := range exchange.Fields {
		if !optional[n] {
			needed = append(needed, n)
		}
	}
	if err := missing(values, labels, needed); err != nil {
		return nil, err
	}
	return s.byExchange(ctx, only(values, exchange.Fields), clientName)
}

// filled is whether any of the fields names was filled in.
func filled(values map[string]string, names []string) bool {
	for _, n := range names {
		if strings.TrimSpace(values[n]) != "" {
			return true
		}
	}
	return false
}

// labelled is the fields' labels, in a list.
func labelled(labels map[string]string, names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = labels[n]
	}
	return strings.Join(out, ", ")
}

// missing asks for the fields of names left empty.
func missing(values, labels map[string]string, names []string) error {
	var empty []string
	for _, n := range names {
		if strings.TrimSpace(values[n]) == "" {
			empty = append(empty, labels[n])
		}
	}
	if len(empty) > 0 {
		return &signin.Rejected{Msg: "Also fill in: " + strings.Join(empty, ", ") + "."}
	}
	return nil
}

// only is the values of the fields names.
func only(values map[string]string, names []string) map[string]string {
	out := map[string]string{}
	for _, n := range names {
		out[n] = values[n]
	}
	return out
}

func pyRepr(s string) string {
	q := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = `"`
	}
	return q + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), q, `\`+q) + q
}

func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}
