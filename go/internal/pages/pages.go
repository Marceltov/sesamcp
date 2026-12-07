// Package pages draws the pages a person sees during sign-in: the form, the code page and the dead ends that explain a
// broken flow. The markup, styles and icons are the Python service's (signin/pages.py, signin/icons.py), byte for byte,
// so a person sees no difference.
package pages

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

// Cobalt on ink, the docs site's colours; light and dark follow the browser. No JavaScript, no web fonts and nothing
// loaded from elsewhere: the page sits in an OAuth flow and stands on its own.
const Style = ":root{--accent:#2348a8;--accent-hover:#1b2f73;--ink:#121a2b;--muted:#4a5570;--line:#c9d1e0;--hair:rgba(18,26,43,.1);" +
	"--bg:#edf1f8;--card:#fff;--field:#fff;--danger:#a3261b;--danger-bg:#fdf0ee;--focus:#1b2f73;--on-accent:#fff;" +
	`--font:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--font-heading:"Iowan Old Style",Charter,Georgia,serif;` +
	"--font-eyebrow:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--radius:14px;--radius-sm:8px;--logo-height:2.25rem;" +
	"color-scheme:light dark}" +
	"@media (prefers-color-scheme:dark){:root{--accent:#9db6ff;--accent-hover:#c7d5ff;--ink:#e3e7ef;--muted:#a7b0c4;" +
	"--line:#3a4560;--hair:rgba(227,231,239,.1);--bg:hsl(224 26% 9%);--card:hsl(224 24% 13%);--field:hsl(224 26% 10%);" +
	"--danger:#ffb4a8;--danger-bg:rgba(255,120,100,.1);--focus:#9db6ff;--on-accent:hsl(224 26% 9%)}}" +
	"*{box-sizing:border-box}" +
	"body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem 1rem;background:var(--bg);" +
	"color:var(--ink);font:16px/1.55 var(--font)}" +
	".card{width:100%;max-width:26rem;background:var(--card);border:1px solid var(--hair);border-radius:var(--radius);" +
	"padding:2rem 1.75rem;box-shadow:0 1px 2px rgba(18,26,43,.04),0 12px 32px -12px rgba(18,26,43,.18)}" +
	".eyebrow{margin:0 0 .35rem;font:600 .72rem/1.2 var(--font-eyebrow);" +
	"letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}" +
	"h1{margin:0 0 1rem;font:600 1.85rem/1.15 var(--font-heading);letter-spacing:-.01em;" +
	"overflow-wrap:anywhere}" +
	"h2{margin:0 0 .5rem;font-size:1.1rem;line-height:1.35}p{margin:0 0 1rem}" +
	".consent{color:var(--muted)}.consent b{color:var(--ink);font-weight:600}" +
	".host{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em;overflow-wrap:anywhere}" +
	".warn{color:var(--ink);font-weight:600}" +
	".error{margin:0 0 1.25rem;padding:.7rem .9rem;border-radius:var(--radius-sm);border-left:3px solid var(--danger);" +
	"background:var(--danger-bg);color:var(--danger);font-weight:500}" +
	"form{margin:1.5rem 0 0}.field{margin:0 0 1.5rem}details .field{margin-bottom:1rem}" +
	".icon{flex:none;width:1em;height:1em;vertical-align:-.125em}" +
	".head{display:flex;gap:1rem;justify-content:space-between;align-items:center;flex-wrap:wrap;margin:0 0 .5rem}" +
	"label{display:inline-flex;gap:.45rem;align-items:center;font-weight:600;font-size:.94rem}" +
	"label .icon{color:var(--accent)}" +
	".head a{display:inline-flex;gap:.25rem;align-items:center;font-size:.88rem;font-weight:600;color:var(--accent);" +
	"text-underline-offset:.15em}" +
	".hint,.path,.bullets{margin:0 0 .6rem;font-size:.88rem;color:var(--muted)}" +
	".path{display:flex;flex-wrap:wrap;gap:.3rem;align-items:center}.path .icon{color:var(--muted)}" +
	".path span{color:var(--ink);font-weight:500}" +
	".bullets p{display:flex;gap:.45rem;align-items:center;margin:0 0 .2rem}" +
	".bullets ul{margin:0;padding-left:2.4rem;color:var(--ink)}.bullets li{margin:.1rem 0}" +
	".bullets li::marker{color:var(--accent)}" +
	"input{display:block;width:100%;margin-top:.85rem;padding:.65rem .8rem;font:inherit;font-weight:400;" +
	"color:var(--ink);background:var(--field);border:1px solid var(--line);border-radius:var(--radius-sm)}" +
	"input:focus-visible,button:focus-visible,summary:focus-visible{outline:2px solid var(--focus);outline-offset:2px;" +
	"border-color:var(--accent)}" +
	"details{margin:0 0 1rem;border:1px solid var(--hair);border-radius:var(--radius-sm);padding:.6rem .85rem}" +
	"details[open]{padding-bottom:.1rem}" +
	"summary{display:flex;gap:.6em;align-items:baseline;cursor:pointer;font-size:.92rem;font-weight:600;" +
	"color:var(--muted);list-style:none}summary::-webkit-details-marker{display:none}" +
	`summary::before{content:"";flex:none;display:inline-block;width:.45em;height:.45em;margin-bottom:.12em;` +
	"border:solid currentColor;border-width:0 2px 2px 0;transform:rotate(-45deg);transition:transform .15s}" +
	"details[open] summary{margin-bottom:.85rem}details[open] summary::before{transform:rotate(45deg)}" +
	"button{display:flex;gap:.5rem;align-items:center;justify-content:center;width:100%;margin-top:.25rem;" +
	"padding:.75rem 1rem;font:inherit;font-weight:600;line-height:1.2;" +
	"color:var(--on-accent);background:var(--accent);border:0;border-radius:var(--radius-sm);cursor:pointer}" +
	"button:hover{background:var(--accent-hover)}" +
	"button.quiet{background:none;color:var(--accent);padding:.25rem 1rem}button.quiet:hover{background:none;color:var(--accent-hover)}" +
	".steps p{padding-left:.9rem;border-left:2px solid var(--hair)}" +
	".steps b{display:block;font-size:.8rem;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}" +
	".logo{display:block;height:var(--logo-height);max-width:100%;background:var(--ink)}" +
	"img.logo{background:none}.brand{display:flex;gap:.75rem;align-items:center}" +
	".sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}" +
	"@media (prefers-reduced-motion:reduce){summary::before{transition:none}}"

// ThemeVariables is what a theme may set: the page's own CSS variables, nothing else.
var ThemeVariables = map[string]bool{
	"accent": true, "accent-hover": true, "ink": true, "muted": true, "line": true, "hair": true, "bg": true, "card": true,
	"field": true, "danger": true, "danger-bg": true, "focus": true, "on-accent": true, "font": true, "font-heading": true,
	"font-eyebrow": true, "radius": true, "radius-sm": true, "logo-height": true,
}

// Colours, lengths and font lists; no ";", braces or angle brackets that could end the rule, and no url().
var safeValue = regexp.MustCompile(`^[A-Za-z0-9#\s.,%()"'+\-/]+$`)
var dataURI = regexp.MustCompile(`^data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/]+=*$`)

// KV is one CSS variable of a theme, in its place.
type KV struct{ Key, Value string }

// Theme is how the sign-in pages look, in the service's own design (PageTheme).
type Theme struct {
	Light, Dark []KV
	Logo        string // a data:image/...;base64, URI, or ""
	LogoRatio   float64
	LogoTint    bool
	LogoName    bool
}

func sortedNames() string {
	names := make([]string, 0, len(ThemeVariables))
	for n := range ThemeVariables {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// Check is PageTheme's own check.
func (t *Theme) Check() error {
	schemes := [][]KV{t.Light, t.Dark}
	for _, scheme := range schemes {
		for _, kv := range scheme {
			if !ThemeVariables[kv.Key] {
				return fmt.Errorf("PageTheme: unknown variable %s; known: %s", PyRepr(kv.Key), sortedNames())
			}
			if !safeValue.MatchString(kv.Value) || strings.Contains(strings.ToLower(kv.Value), "url(") {
				return fmt.Errorf("PageTheme: value of %s is not a plain CSS value: %s", PyRepr(kv.Key), PyRepr(kv.Value))
			}
		}
	}
	if t.Logo != "" {
		if !dataURI.MatchString(t.Logo) {
			return fmt.Errorf("PageTheme: logo must be a data:image/...;base64, URI")
		}
		if t.LogoRatio <= 0 {
			return fmt.Errorf("PageTheme: a logo needs logo_ratio (its width divided by its height)")
		}
	}
	return nil
}

func (t *Theme) css() string {
	css := ""
	join := func(kvs []KV) string {
		parts := make([]string, len(kvs))
		for i, kv := range kvs {
			parts[i] = "--" + kv.Key + ":" + kv.Value
		}
		return strings.Join(parts, ";")
	}
	if len(t.Light) > 0 {
		css += ":root{" + join(t.Light) + "}"
	}
	if len(t.Dark) > 0 {
		css += "@media (prefers-color-scheme:dark){:root{" + join(t.Dark) + "}}"
	}
	if t.Logo != "" && !t.LogoTint {
		css += fmt.Sprintf(".logo{aspect-ratio:%.4f}", t.LogoRatio)
	} else if t.Logo != "" {
		mask := fmt.Sprintf(`url("%s") left center/contain no-repeat`, t.Logo)
		css += fmt.Sprintf(".logo{aspect-ratio:%.4f;-webkit-mask:%s;mask:%s}", t.LogoRatio, mask, mask)
	}
	return css
}

// FieldIcons are the icons a field may name.
var FieldIcons = map[string]bool{iconKey: true, "lock": true, "user": true, iconMail: true}

// Field is one input of the sign-in form (LoginField).
type Field struct {
	Name, Label, Type       string
	Required                bool
	Autocomplete, Inputmode string
	Hint, Group, Icon       string
	LinkText, LinkURL       string
	Path                    []string
	BulletsLabel            string
	Bullets                 []string
	HasBullets              bool
}

// Check is LoginField's own check.
func (f *Field) Check() error {
	if f.Icon != "" && !FieldIcons[f.Icon] {
		return fmt.Errorf("LoginField.icon must be one of key, lock, mail, user, not %s", PyRepr(f.Icon))
	}
	if f.LinkURL != "" || f.LinkText != "" {
		s, _ := urls.Parse(f.LinkURL)
		if s.Scheme != "https" && s.Scheme != "http" {
			return fmt.Errorf("LoginField.link must be an http(s) URL, not %s", PyRepr(f.LinkURL))
		}
	}
	return nil
}

// Escape is Python's html.escape: & < > " and '.
func Escape(s string) string {
	if !strings.ContainsAny(s, `&<>"'`) {
		return s
	}
	return escaper.Replace(s)
}

var escaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")

// PyRepr is Python's repr of a text, for messages that quote what the config says.
func PyRepr(s string) string {
	quote := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = `"`
	}
	var b strings.Builder
	b.WriteString(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case string(r) == quote:
			b.WriteString(`\` + quote)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(quote)
	return b.String()
}

// Page is a page to send: its status and its HTML.
type Page struct {
	Status int
	HTML   string
	Header http.Header // more headers, e.g. Retry-After
}

// Write sends the page with the headers every sign-in page carries.
func (p *Page) Write(w http.ResponseWriter) {
	h := w.Header()
	for k, vs := range p.Header {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	// DENY framing so the form can't be clickjacked. Under no-referrer a browser would send `Origin: null` with the page's
	// own form.
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Content-Length", fmt.Sprint(len(p.HTML)))
	w.WriteHeader(p.Status)
	_, _ = w.Write([]byte(p.HTML))
}

func page(serviceName, eyebrow, inner string, status int, theme *Theme) *Page {
	e := Escape(serviceName)
	style := Style
	if theme != nil {
		style += theme.css()
	}
	heading := e
	if theme != nil && theme.Logo != "" {
		logo := `<span class="logo" aria-hidden="true"></span>`
		if !theme.LogoTint {
			logo = `<img class="logo" src="` + Escape(theme.Logo) + `" alt="">`
		}
		if theme.LogoName {
			heading = `<span class="brand">` + logo + `<span>` + e + `</span></span>`
		} else {
			heading = logo + `<span class="sr">` + e + `</span>`
		}
	}
	body := `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1">` +
		"<title>" + e + " login</title><style>" + style + "</style></head><body>" +
		`<main class="card"><p class="eyebrow">` + Escape(eyebrow) + "</p><h1>" + heading + "</h1>" + inner + "</main></body></html>"
	return &Page{Status: status, HTML: body}
}

func input(f Field, first bool) string {
	fid := Escape("f-" + f.Name)
	label := Escape(f.Label)
	if f.Icon != "" {
		label = Icon(f.Icon) + label
	}
	link := ""
	if f.LinkURL != "" || f.LinkText != "" {
		link = `<a href="` + Escape(f.LinkURL) + `" target="_blank" rel="noopener noreferrer">` + Escape(f.LinkText) +
			Icon("arrow-up-right") + "</a>"
	}
	return `<div class="field"><div class="head"><label for="` + fid + `">` + label + "</label>" + link + "</div>" +
		about(f, fid) + "<input " + strings.Join(inputAttrs(f, fid, first), " ") + "></div>"
}

// inputAttrs is the attributes of a field's input; it is described by the hint, the path and the bullets it has.
func inputAttrs(f Field, fid string, first bool) []string {
	attrs := []string{`id="` + fid + `"`, `name="` + Escape(f.Name) + `"`, `type="` + f.Type + `"`}
	if f.Required {
		attrs = append(attrs, "required")
	}
	if f.Autocomplete != "" {
		attrs = append(attrs, `autocomplete="`+Escape(f.Autocomplete)+`"`)
	}
	if f.Inputmode != "" {
		attrs = append(attrs, `inputmode="`+Escape(f.Inputmode)+`"`)
	}
	var parts []string
	if f.Hint != "" {
		parts = append(parts, fid+"-hint")
	}
	if len(f.Path) > 0 {
		parts = append(parts, fid+"-path")
	}
	if f.HasBullets {
		parts = append(parts, fid+"-bullets")
	}
	if len(parts) > 0 {
		attrs = append(attrs, `aria-describedby="`+strings.Join(parts, " ")+`"`)
	}
	if first {
		attrs = append(attrs, "autofocus")
	}
	return attrs
}

// about is what the page says about a field: its hint, the path to where its value is found, and the bullets.
func about(f Field, fid string) string {
	out := ""
	if f.Hint != "" {
		out = `<p class="hint" id="` + fid + `-hint">` + Escape(f.Hint) + "</p>"
	}
	if len(f.Path) > 0 {
		steps := make([]string, len(f.Path))
		for i, s := range f.Path {
			steps[i] = "<span>" + Escape(s) + "</span>"
		}
		out += `<p class="path" id="` + fid + `-path">` + Icon("mouse-pointer-click") + strings.Join(steps, Icon("chevron-right")) + "</p>"
	}
	if f.HasBullets {
		items := ""
		for _, i := range f.Bullets {
			items += "<li>" + Escape(i) + "</li>"
		}
		out += `<div class="bullets" id="` + fid + `-bullets"><p>` + Icon("shield-check") + Escape(f.BulletsLabel) + "</p>" +
			"<ul>" + items + "</ul></div>"
	}
	return out
}

// fieldEmail is the email field: its name, its input type and its autocomplete token.
const fieldEmail = "email"

var emailField = Field{Name: fieldEmail, Label: "Email address", Type: fieldEmail, Required: true, Autocomplete: fieldEmail, Icon: iconMail}
var codeField = Field{Name: "code", Label: "Code from the mail", Type: "text", Required: true, Autocomplete: "one-time-code", Inputmode: "numeric", Icon: iconKey}

// inputs is the ungrouped fields in order, then one collapsed section per group, in order of first appearance. The first
// ungrouped field gets the focus; a field inside a closed section can't take it.
func inputs(fields []Field) string {
	html := ""
	n := 0
	var order []string
	groups := map[string][]Field{}
	for _, f := range fields {
		if f.Group == "" {
			html += input(f, n == 0)
			n++
			continue
		}
		if _, ok := groups[f.Group]; !ok {
			order = append(order, f.Group)
		}
		groups[f.Group] = append(groups[f.Group], f)
	}
	for _, title := range order {
		inner := ""
		for _, f := range groups[title] {
			inner += input(f, false)
		}
		html += "<details><summary>" + Escape(title) + "</summary>" + inner + "</details>"
	}
	return html
}

// Login is what the sign-in page shows.
type Login struct {
	ServiceName, PendingID, ClientName, RedirectHost string
	Fields                                           []Field
	Error                                            string
	Status                                           int
	OidcName                                         string // "" without a provider's button
	Theme                                            *Theme
	FormGroup                                        string
	OidcExtra                                        string
	Action                                           string
	Note                                             string
	Email                                            bool
}

// LoginPage is who is asking, where the code goes, and the ways in.
func LoginPage(l Login) *Page {
	if l.Status == 0 {
		l.Status = 200
	}
	if l.FormGroup == "" {
		l.FormGroup = "Use an API key or password instead"
	}
	err := ""
	if l.Error != "" {
		err = `<p class="error" role="alert">` + Escape(l.Error) + "</p>"
	}
	hidden := `<input type="hidden" name="id" value="` + Escape(l.PendingID) + `">`
	ways := ""
	if l.OidcName != "" {
		ways += `<form method="post">` + hidden + l.OidcExtra + `<button name="way" value="oidc">` +
			Icon("log-in") + "Continue with " + Escape(l.OidcName) + "</button></form>"
	}
	if l.Email {
		ways += `<form method="post">` + hidden + input(emailField, true) + l.OidcExtra + `<button name="way" value="email">` +
			Icon(iconMail) + "Send me a code</button></form>"
	}
	if len(l.Fields) > 0 {
		target := ""
		if l.Action != "" {
			target = ` action="` + Escape(l.Action) + `"`
		}
		form := `<form method="post"` + target + ">" + hidden + inputs(l.Fields) + `<button name="way" value="form">` +
			Icon("log-in") + "Authorize</button></form>"
		if l.OidcName != "" || l.Email {
			open := ""
			if l.Error != "" {
				open = " open"
			}
			ways += "<details" + open + "><summary>" + Escape(l.FormGroup) + "</summary>" + form + "</details>"
		} else {
			ways += form
		}
	}
	note := ""
	if l.Note != "" {
		note = `<p class="consent">` + Escape(l.Note) + "</p>"
	}
	return page(l.ServiceName, "Sign in",
		err+`<p class="consent"><b>`+Escape(l.ClientName)+"</b> wants access to your "+Escape(l.ServiceName)+". "+
			`After login you will be sent to <b class="host">`+Escape(l.RedirectHost)+"</b>. "+
			`<span class="warn">Only continue if you started this.</span></p>`+note+ways, l.Status, l.Theme)
}

// CodePage is where the code from the mail is typed in. It looks the same for an address that got none.
func CodePage(serviceName, roundID, address, clientName, redirectHost, errText string, status int, theme *Theme) *Page {
	err := ""
	if errText != "" {
		err = `<p class="error" role="alert">` + Escape(errText) + "</p>"
	}
	start := `<form method="post" action="/login/code"><input type="hidden" name="id" value="` + Escape(roundID) + `">`
	return page(serviceName, "Sign in",
		err+`<p class="consent">If <b>`+Escape(address)+"</b> may sign in, a code is on its way there. Type it in here, "+
			"in this browser; you can read the mail on any device.</p>"+
			`<p class="consent">It lets <b>`+Escape(clientName)+"</b> use your "+Escape(serviceName)+" and sends you to "+
			`<b class="host">`+Escape(redirectHost)+`</b>. <span class="warn">Only continue if you started this.</span></p>`+
			start+input(codeField, true)+`<button name="way" value="code">`+Icon("log-in")+"Authorize</button></form>"+
			start+`<button class="quiet" name="way" value="again">Send a new code</button></form>`, status, theme)
}

// DeadEnd is a sign-in that can't continue from here. The usual cause is the MCP client interrupting its own flow, so it
// says that it isn't the server's fault and gives the fix. With interrupted false only `what` is shown.
func DeadEnd(serviceName, heading, what string, status int, interrupted bool, theme *Theme) *Page {
	steps := ""
	if interrupted {
		steps = `<div class="steps">` +
			"<p><b>Why</b>Your app most likely interrupted its own login, for example by asking you to " +
			"log in to the app itself partway through, and then lost track of this one. Nothing is wrong " +
			"with this server.</p><p><b>Fix</b>Go back to your app and use its Reconnect button, or " +
			"remove the connector and add it again. Being logged in to the app first avoids the " +
			"interruption.</p></div>"
	}
	return page(serviceName, "Login can't continue",
		"<h2>"+Escape(heading)+`</h2><p class="consent">`+Escape(what)+"</p>"+steps, status, theme)
}
