package config

import "sort"

// What a sign-in grants: the names a placeholder may use, by the way the person signed in.

type set map[string]bool

func setOf(names ...string) set {
	s := set{}
	for _, n := range names {
		s[n] = true
	}
	return s
}

func (s set) union(o set) set {
	out := set{}
	for k := range s {
		out[k] = true
	}
	for k := range o {
		out[k] = true
	}
	return out
}

func (s set) intersect(o set) set {
	out := set{}
	for k := range s {
		if o[k] {
			out[k] = true
		}
	}
	return out
}

func (s set) sorted() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Service) fieldNames() set {
	out := set{}
	for _, f := range s.Fields {
		out[f.Name] = true
	}
	return out
}

// FormWays is the variables each way through the form gives.
func (s *Service) FormWays() []set {
	every, login := s.fieldNames(), s.Login
	var ways []set
	if login.Verify != nil {
		if len(login.Verify.Fields) > 0 {
			ways = append(ways, setOf(login.Verify.Fields...))
		} else {
			ways = append(ways, every)
		}
	}
	if login.Exchange != nil {
		w := every
		if len(login.Exchange.Fields) > 0 {
			w = setOf(login.Exchange.Fields...)
		}
		ways = append(ways, w.union(login.Exchange.Taken()))
	}
	if len(ways) == 0 {
		ways = append(ways, every)
	}
	return ways
}

// FormGrantNames is what a sign-in through the form produces (also a key linked once).
func (s *Service) FormGrantNames() set {
	if s.Login.FormKind() == formUsers {
		return setOf("user") // never the password: the upstream doesn't need it
	}
	ways := s.FormWays()
	out := ways[0]
	for _, w := range ways[1:] {
		out = out.intersect(w)
	}
	return out
}

func (s *Service) oidcGrantNames() set {
	o := s.Login.Oidc
	if o.Link {
		return s.FormGrantNames().union(setOf("user"))
	}
	if o.Credential != nil {
		return setOf("user", o.Credential.Variable)
	}
	return setOf("user")
}

// GrantNames is the variables every grant holds, before `vars` are derived: with two ways in, only what both give.
func (s *Service) GrantNames() set {
	var ways []set
	if s.Login.FormKind() != "" {
		ways = append(ways, s.FormGrantNames())
	}
	if s.StaticTokens != "" {
		ways = append(ways, setOf(s.StaticTokens))
	}
	if s.Login.Oidc != nil {
		ways = append(ways, s.oidcGrantNames())
	}
	if s.Login.App != nil {
		w := set{}
		for _, p := range s.Login.App.Take {
			w[p.Key] = true
		}
		ways = append(ways, w)
	}
	if s.Login.Email != nil {
		if s.Login.Email.Link {
			ways = append(ways, s.FormGrantNames())
		} else {
			ways = append(ways, setOf(loginEmail))
		}
	}
	out := ways[0]
	for _, w := range ways[1:] {
		out = out.intersect(w)
	}
	return out
}

func (s *Service) varsDump() []any {
	out := make([]any, 0, len(s.Vars))
	for _, v := range s.Vars {
		out = append(out, v.Template)
	}
	return out
}

// GrantVariables is what a grant keeps: only the names the upstream headers, vars and revoke use (plus the user name).
func (s *Service) GrantVariables() set {
	used := set(MustPlaceholders(s.UpstreamHeaders)).union(MustPlaceholders(s.varsDump()))
	if s.Revoke != nil {
		used = used.union(MustPlaceholders(s.Revoke.dump()))
	}
	keep := used.intersect(s.GrantNames())
	if s.Login.FormKind() != "" {
		all := set{}
		for _, w := range s.FormWays() {
			all = all.union(w)
		}
		keep = keep.union(used.intersect(all))
	}
	if s.Login.Email != nil && !s.Login.Email.Link {
		keep[loginEmail] = true
	}
	if s.Login.FormKind() == formUsers || s.Login.Oidc != nil || s.Login.App != nil {
		keep["user"] = true
	}
	return keep
}

// UsesAccessToken is whether the credential request needs the provider's access token.
func (o *Oidc) UsesAccessToken() bool {
	return o.Credential != nil && MustPlaceholders(o.Credential.Request.dump())["access_token"]
}

// RevokeNeeds is what a grant must hold to be revoked: the revoke request's placeholders but the derived ones.
func (s *Service) RevokeNeeds() set {
	needed := set(MustPlaceholders(s.Revoke.dump()))
	for _, v := range s.Vars {
		delete(needed, v.Name)
	}
	return needed
}
