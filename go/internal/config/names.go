package config

// The config's own words used more than twice: the ways of signing in (login.oidc, login.app, login.email), the kinds of
// a login form (login.users, .upstream, .exchange, .verify), and a few values.
const (
	loginOIDC    = "oidc"
	loginApp     = "app"
	loginEmail   = "email" // also the key its grant carries
	formUsers    = "users"
	formUpstream = "upstream"
	formExchange = "exchange"
	formVerify   = "verify"

	keyUpstream    = "upstream" // the service's upstream: the MCP server proxied
	fieldTypeEmail = "email"
	scopeEmail     = "email"
	mimeJPEG       = "image/jpeg"
)
