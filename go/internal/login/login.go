// Package login is what the config makes of a sign-in (login.py): how the form is checked (users, upstream, exchange,
// verify), who a provider or the app signed in, the credential made and made again, revoke, and a raw token passed on.
// Passwords and tokens from the form are never logged.
package login

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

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

// -- argon2id, as argon2-cffi writes it -----------------------------------------------------------

const (
	argonTime, argonMemory, argonThreads, argonLength, argonSalt = 3, 64 * 1024, 4, 32, 16
)

// a check takes a moment and 64 MiB: few at a time.
var verifiers = make(chan struct{}, 2)

// HashPassword is an argon2id hash in the PHC format argon2-cffi writes.
func HashPassword(password string) string {
	salt := make([]byte, argonSalt)
	_, _ = rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonLength)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads, enc.EncodeToString(salt),
		enc.EncodeToString(key))
}

// checked for an unknown user name, so it takes as long as a wrong password and doesn't reveal names. A fixed one: made at
// start, it would cost every instance 64 MiB of memory whether or not its config has users.
const dummyHash = "$argon2id$v=19$m=65536,t=3,p=4$KKGeYFoz6uk4zaY1LzL6GA$ocoA9IyxF3umC4QkNiTBeOdu0t3y0RHdm/u9IgM8ndE"

// VerifyPassword is whether password matches an argon2id hash.
func VerifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 4<<20 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[4])
	want, err2 := enc.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 1024 {
		return false
	}
	verifiers <- struct{}{}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	// The 64 MiB go back to the system now, not minutes later: an instance stays small between sign-ins.
	debug.FreeOSMemory()
	<-verifiers
	return subtle.ConstantTimeCompare(got, want) == 1
}

// -- requests the config describes ----------------------------------------------------------------

// header is a value as bytes the app can be sent; what no header can hold is no key the app could know.
func header(value string) (string, error) {
	var b strings.Builder
	for _, r := range value {
		if r == '\t' || (r >= 0x20 && r <= 0x7e) || (r >= 0x80 && r <= 0xff) {
			b.WriteByte(byte(r))
			continue
		}
		return "", &signin.Rejected{Msg: "This login holds characters that cannot be sent."}
	}
	return b.String(), nil
}

// Kind is a transport error's kind, as the Python service names it.
type transportError struct{ kind string }

func (e *transportError) Error() string { return e.kind }
func (e *transportError) Kind() string  { return e.kind }

func kindOf(err error) string {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) && ne.Timeout() {
		return "ReadTimeout"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"), strings.Contains(s, "no such host"), strings.Contains(s, "connect:"):
		return "ConnectError"
	case strings.Contains(s, "unsupported protocol"):
		return "UnsupportedProtocol"
	}
	return "HTTPError"
}

type answer struct {
	status int
	body   []byte
}

func (a *answer) ok() bool { return a.status >= 200 && a.status < 300 }

// data is the answer's JSON, objects as *config.Map; ok false when it is none.
func (a *answer) data() (any, bool) {
	d := json.NewDecoder(bytes.NewReader(a.body))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, false
	}
	if d.More() {
		return nil, false
	}
	return v, true
}

func (s *Service) send(ctx context.Context, req *config.HTTPRequest, vars map[string]string) (*answer, error) {
	u, err := config.Render(req.URL, vars)
	if err != nil {
		return nil, err
	}
	var body io.Reader
	var rendered any
	if req.JSON != nil {
		rendered, err = config.RenderJSON(req.JSON, vars)
		if err != nil {
			return nil, err
		}
		b, _ := marshal(rendered)
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, req.Method, u, body)
	if err != nil {
		return nil, &transportError{"UnsupportedProtocol"}
	}
	if req.JSON != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, h := range req.Headers {
		v, err := config.Render(h.Value, vars)
		if err != nil {
			return nil, err
		}
		if v, err = header(v); err != nil {
			return nil, err
		}
		r.Header[http.CanonicalHeaderKey(h.Key)] = []string{v}
	}
	resp, err := s.Client.Do(r)
	if err != nil {
		return nil, &transportError{kindOf(err)}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, &transportError{"ReadError"}
	}
	return &answer{resp.StatusCode, b}, nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n"), err
}

// -- the service's sign-in ------------------------------------------------------------------------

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
	if field != "" {
		if data, ok := a.data(); ok {
			if code, found := config.Pick(data, field); found && code != nil {
				if m, ok := s.Config.Messages.Get(pyStr(code)); ok {
					return m
				}
			}
		}
	}
	if m, ok := s.Config.Messages.Get(strconv.Itoa(a.status)); ok {
		return m
	}
	if said := s.said(a, reason); said != "" {
		return said
	}
	return fmt.Sprintf("The login was refused (HTTP %d).", a.status)
}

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
		v, found := config.Pick(data, take.Value)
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

// identity is login.oidc: who the provider signed in, and with credential the upstream's credential made for them.
func (s *Service) identity() (func(context.Context, map[string]any, signin.Client) (signin.Grant, error), func(context.Context, signin.Grant) (signin.Grant, error)) {
	o := s.Config.Login.Oidc
	users, groups := setOf(o.AllowedUsers), setOf(o.AllowedGroups)
	check := func(ctx context.Context, claims map[string]any, _ signin.Client) (signin.Grant, error) {
		name, _ := claims[o.UserClaim].(string)
		name = strings.TrimSpace(name)
		list, _ := claims["groups"].([]any)
		if name == "" {
			return nil, &signin.Rejected{Msg: fmt.Sprintf("%s sent no %s for this account.", o.Name, o.UserClaim)}
		}
		if !users[name] && !anyOf(list, groups) {
			return nil, &signin.Rejected{Msg: fmt.Sprintf("%s may not use %s.", name, s.Config.ServiceName)}
		}
		if o.Link {
			return nil, nil // allowed, and the key comes from the link (or is asked for once)
		}
		if o.Credential == nil {
			return signin.Grant{keyUser: name}, nil
		}
		return s.credentialGrant(ctx, name, claims)
	}
	var remint func(context.Context, signin.Grant) (signin.Grant, error)
	if o.Credential != nil && o.Credential.Renew {
		remint = s.remint
	}
	return check, remint
}

// credentialGrant is the grant of someone the provider signed in, with the credential login.oidc.credential made for them.
func (s *Service) credentialGrant(ctx context.Context, name string, claims map[string]any) (signin.Grant, error) {
	o := s.Config.Login.Oidc
	inputs := map[string]string{keyUser: name}
	if o.UsesAccessToken() {
		access, ok := claims["access_token"].(string)
		if !ok || access == "" {
			return nil, &signin.Rejected{Msg: fmt.Sprintf("%s sent no access token to create the %s login.", o.Name, s.Config.ServiceName)}
		}
		inputs["access_token"] = access
	}
	made, err := s.mint(ctx, inputs)
	if err != nil {
		return nil, err
	}
	out := signin.Grant{keyUser: name}
	for k, v := range made {
		out[k] = v
	}
	for k, v := range s.account([]string{name}) {
		out[k] = v
	}
	if o.Credential.Renew {
		out[Renewable] = "1"
	}
	return out, nil
}

// remint makes the credential of a renewable grant again.
func (s *Service) remint(ctx context.Context, grant signin.Grant) (signin.Grant, error) {
	user := grant[keyUser]
	if grant[Renewable] != "1" || user == "" {
		return nil, nil
	}
	made, err := s.mint(ctx, map[string]string{keyUser: user})
	if err != nil {
		return nil, err
	}
	out := signin.Grant{}
	for k, v := range grant {
		if k != expires {
			out[k] = v
		}
	}
	for k, v := range made {
		out[k] = v
	}
	return out, nil
}

// mint is login.oidc.credential's request: the upstream's credential for the person in inputs.
func (s *Service) mint(ctx context.Context, inputs map[string]string) (signin.Grant, error) {
	cred := s.Config.Login.Oidc.Credential
	a, err := s.send(ctx, &cred.Request, inputs)
	if err != nil {
		var te *transportError
		if errors.As(err, &te) {
			s.log.Warn("login: the credential URL is unreachable: " + te.kind)
			return nil, unreachable
		}
		return nil, err
	}
	if !a.ok() {
		return nil, &signin.Rejected{Msg: fmt.Sprintf("%s refused to create a login for %s (HTTP %d).", s.Config.ServiceName,
			inputs[keyUser], a.status)}
	}
	data, _ := a.data()
	obj, _ := data.(map[string]any)
	token, ok := obj[cred.Token].(string)
	if !ok || token == "" {
		return nil, &signin.Rejected{Msg: "The answer holds no " + pyRepr(cred.Token) + "."}
	}
	out := signin.Grant{cred.Variable: token}
	if e, ok := number(obj["expires_in"]); cred.Renew && ok && e > 0 {
		out[expires] = strconv.FormatInt(int64(float64(time.Now().Unix())+e), 10)
	}
	return out, nil
}

// setOf is the names as a set.
func setOf(names []string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

// anyOf is whether the list holds a text of the set.
func anyOf(list []any, set map[string]bool) bool {
	for _, x := range list {
		if t, ok := x.(string); ok && set[t] {
			return true
		}
	}
	return false
}

// app is login.app: the token answer says who it is and holds the credential; both are taken by take.
func (s *Service) app() (func(context.Context, map[string]any, signin.Client) (signin.Grant, error), func(context.Context, signin.Grant, map[string]any) (signin.Grant, error)) {
	a := s.Config.Login.App
	users, groups := setOf(a.AllowedUsers), setOf(a.AllowedGroups)
	var userPath []config.Pair
	for _, p := range a.Take {
		if p.Key == keyUser {
			userPath = append(userPath, p)
		}
	}
	check := func(_ context.Context, answer map[string]any, _ signin.Client) (signin.Grant, error) {
		who, err := s.took(answer, userPath, "user name")
		if err != nil {
			return nil, err
		}
		user := who[keyUser]
		if !users[user] && !anyOf(groupList(answer, a.Groups), groups) {
			return nil, &signin.Rejected{Msg: fmt.Sprintf("%s may not use %s.", user, s.Config.ServiceName)}
		}
		cred, err := s.took(answer, a.CredentialTake(), "credential")
		if err != nil {
			return nil, err
		}
		out := signin.Grant{keyUser: user}
		for _, g := range []signin.Grant{cred, s.account([]string{user}), lifetime(answer, "")} {
			for k, v := range g {
				out[k] = v
			}
		}
		return out, nil
	}
	renew := func(_ context.Context, grant signin.Grant, answer map[string]any) (signin.Grant, error) {
		cred, err := s.took(answer, a.CredentialTake(), "credential")
		if err != nil {
			return nil, err
		}
		out := signin.Grant{}
		for k, v := range grant {
			if k != refresh && k != expires {
				out[k] = v
			}
		}
		for _, g := range []signin.Grant{cred, lifetime(answer, grant[refresh])} {
			for k, v := range g {
				out[k] = v
			}
		}
		return out, nil
	}
	return check, renew
}

// took is what login.app's take picks from the app's answer: each a text, or a whole number.
func (s *Service) took(answer map[string]any, paths []config.Pair, what string) (signin.Grant, error) {
	out := signin.Grant{}
	for _, p := range paths {
		v, found := config.Pick(answer, p.Value)
		text, ok := "", false
		if found {
			text, ok = textOrWhole(v)
		}
		if !ok || strings.TrimSpace(text) == "" {
			return nil, &signin.Rejected{Msg: fmt.Sprintf("%s gave no %s (%s), so %s cannot call it as this person.",
				s.Config.Login.App.Name, what, pyRepr(p.Value), s.Config.ServiceName)}
		}
		if p.Key == keyUser {
			text = strings.TrimSpace(text)
		}
		out[p.Key] = text
	}
	return out, nil
}

// groupList is the list at path in the answer, if there is one.
func groupList(answer map[string]any, path string) []any {
	if path == "" {
		return nil
	}
	found, ok := config.Pick(answer, path)
	if !ok {
		return nil
	}
	list, _ := found.([]any)
	return list
}

// textOrWhole is a text, or a whole number as its digits.
func textOrWhole(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		if !strings.ContainsAny(t.String(), ".eE") {
			return t.String(), true
		}
	}
	return "", false
}

// lifetime is the refresh token and the expiry of an app's token answer; kept is the refresh token from before.
func lifetime(answer map[string]any, kept string) signin.Grant {
	out := signin.Grant{}
	if n, ok := answer["refresh_token"].(string); ok && n != "" {
		kept = n
	}
	if kept != "" {
		out[refresh] = kept
	}
	if e, ok := number(answer["expires_in"]); ok && e > 0 {
		out[expires] = strconv.FormatInt(int64(float64(time.Now().Unix())+e), 10)
	}
	return out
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
		needed := c.RevokeNeeds()
		h.OnRevoke = func(ctx context.Context, grant signin.Grant) error {
			for n := range needed {
				if _, ok := grant[n]; !ok {
					return nil // a pasted key has no id to revoke: it stays the person's
				}
			}
			vars, err := config.ComputeVars(c.Vars, grant)
			if err != nil {
				return err
			}
			_, err = s.send(ctx, c.Revoke, vars)
			return err
		}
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
