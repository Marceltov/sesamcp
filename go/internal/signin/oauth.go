package signin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// WriteJSON answers with compact JSON, as Starlette's JSONResponse and pydantic write it.
func WriteJSON(w http.ResponseWriter, status int, v any, headers ...string) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	body := bytes.TrimRight(b.Bytes(), "\n")
	for i := 0; i+1 < len(headers); i += 2 {
		w.Header().Set(headers[i], headers[i+1])
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// Empty answers with a status and nothing else.
func Empty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

// Redirect answers with a redirect, as Starlette's RedirectResponse does.
func Redirect(w http.ResponseWriter, to string, status int) {
	w.Header().Set("Location", quoteURL(to))
	Empty(w, status)
}

// quoteURL is Starlette's quote(url, safe=":/%#?=@[]!$&'()*+,;").
func quoteURL(s string) string {
	const safe = ":/%#?=@[]!$&'()*+,;" + "_.-~"
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(safe, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// CORS lets a page on another site read the answer, as the SDK's cors_middleware does.
func CORS(h http.HandlerFunc, methods string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", methods)
			w.Header().Set("Access-Control-Max-Age", "600")
			w.Header().Set("Access-Control-Allow-Headers", "Accept, Accept-Language, Content-Language, Content-Type, mcp-protocol-version")
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", "2")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		h(w, r)
	}
}

// Metadata is the authorization server's document (RFC 8414), with the RFC 9207 flag.
func (p *Provider) Metadata() any {
	type metadata struct {
		Issuer                        string   `json:"issuer"`
		AuthorizationEndpoint         string   `json:"authorization_endpoint"`
		TokenEndpoint                 string   `json:"token_endpoint"`
		RegistrationEndpoint          string   `json:"registration_endpoint"`
		ResponseTypes                 []string `json:"response_types_supported"`
		GrantTypes                    []string `json:"grant_types_supported"`
		TokenAuthMethods              []string `json:"token_endpoint_auth_methods_supported"`
		RevocationEndpoint            string   `json:"revocation_endpoint"`
		RevocationAuthMethods         []string `json:"revocation_endpoint_auth_methods_supported"`
		CodeChallengeMethods          []string `json:"code_challenge_methods_supported"`
		AuthorizationResponseIssParam bool     `json:"authorization_response_iss_parameter_supported"`
	}
	methods := []string{authNone, authClientSecretPost, authClientSecretBasic}
	return metadata{p.issuer, p.base + "/authorize", p.base + "/token", p.base + "/register", []string{paramCode},
		[]string{grantAuthorizationCode, grantRefreshToken}, methods, p.base + "/revoke", methods, []string{pkceS256}, true}
}

func (p *Provider) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodOptions {
		Empty(w, http.StatusMethodNotAllowed)
		return
	}
	WriteJSON(w, 200, p.Metadata(), "Cache-Control", "public, max-age=3600")
}

// Routes are the authorization server's and the sign-in's.
func (p *Provider) Routes(mux *http.ServeMux) {
	mux.HandleFunc(metadataPath, CORS(p.metadata, "GET, OPTIONS"))
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", CORS(p.token, "POST, OPTIONS"))
	mux.HandleFunc("/register", CORS(p.register, "POST, OPTIONS"))
	mux.HandleFunc("/revoke", p.revokeRoute)
	mux.HandleFunc("/login", p.login)
	if p.Remote != nil {
		mux.HandleFunc("/login/callback", method(p.callback, http.MethodGet))
	}
	if p.Email != nil {
		mux.HandleFunc("/login/code", method(p.code, http.MethodPost))
	}
	if p.link {
		mux.HandleFunc("/login/link", method(p.linkRoute, http.MethodPost))
	}
}

func method(h http.HandlerFunc, allowed ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, m := range allowed {
			if r.Method == m || (m == http.MethodGet && r.Method == http.MethodHead) {
				h(w, r)
				return
			}
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "18")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("Method Not Allowed"))
	}
}
