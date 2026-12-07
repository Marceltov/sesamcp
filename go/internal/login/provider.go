package login

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/marceltov/sesamcp/go/internal/config"
	"github.com/marceltov/sesamcp/go/internal/signin"
)

// Who a provider or the app signed in, and the credential made for them.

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
		return merged(signin.Grant{keyUser: user}, cred, s.account([]string{user}), lifetime(answer, "")), nil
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
		return merged(out, cred, lifetime(answer, grant[refresh])), nil
	}
	return check, renew
}

// merged is out with every key of the grants added, a later grant's over an earlier one's.
func merged(out signin.Grant, grants ...signin.Grant) signin.Grant {
	for _, g := range grants {
		for k, v := range g {
			out[k] = v
		}
	}
	return out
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
