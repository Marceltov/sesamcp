package signin

// The OAuth names this package speaks (RFC 6749, 7591, 7636, 8414), and the few of its own it uses more than twice.
const (
	paramClientID = "client_id"
	paramCode     = "code"
	paramState    = "state"
	paramError    = "error"

	paramErrorDescription = "error_description"
	paramRedirectURI      = "redirect_uri"
	paramGrantType        = "grant_type"

	grantAuthorizationCode = "authorization_code"
	grantRefreshToken      = "refresh_token"

	authNone              = "none"
	authClientSecretPost  = "client_secret_post"
	authClientSecretBasic = "client_secret_basic"

	errInvalidClient = "invalid_client"
	errInvalidGrant  = "invalid_grant"
	pkceS256         = "S256"

	// keyEmail is the email way of signing in: its form field, its link kind and its grant's key.
	keyEmail      = "email"
	claimEmail    = "email"
	fetchSiteNone = "none" // Sec-Fetch-Site of a request the person typed or bookmarked
	kindError     = "error"
)
