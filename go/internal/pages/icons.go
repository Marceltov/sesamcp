package pages

// The few Lucide icons the sign-in page draws, inline: the page loads nothing from elsewhere.
//
// From Lucide 0.515.0 (https://lucide.dev, ISC licence, (c) Lucide Contributors). Each one stands next to a word and is
// hidden from screen readers.
var nodes = map[string]string{
	iconKey: `<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 ` +
		`1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/>` +
		`<circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>`,
	"lock":           `<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>`,
	"user":           `<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>`,
	iconMail:         `<path d="m22 7-8.991 5.727a2 2 0 0 1-2.009 0L2 7"/><rect x="2" y="4" width="20" height="16" rx="2"/>`,
	"arrow-up-right": `<path d="M7 7h10v10"/><path d="M7 17 17 7"/>`,
	"chevron-right":  `<path d="m9 18 6-6-6-6"/>`,
	"shield-check": `<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 ` +
		`4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>` +
		`<path d="m9 12 2 2 4-4"/>`,
	"mouse-pointer-click": `<path d="M14 4.1 12 6"/><path d="m5.1 8-2.9-.8"/><path d="m6 12-1.9 2"/>` +
		`<path d="M7.2 2.2 8 5.1"/><path d="M9.037 9.69a.498.498 0 0 1 .653-.653l11 4.5a.5.5 0 0 ` +
		`1-.074.949l-4.349 1.041a1 1 0 0 0-.74.739l-1.04 4.35a.5.5 0 0 1-.95.074z"/>`,
	"log-in": `<path d="m10 17 5-5-5-5"/><path d="M15 12H3"/><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>`,
}

// Icon is one icon as inline SVG.
func Icon(name string) string {
	return `<svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" ` +
		`stroke-width="2" stroke-linecap="round" stroke-linejoin="round">` + nodes[name] + `</svg>`
}

// Icons are the names of every icon there is.
func Icons() []string {
	names := make([]string, 0, len(nodes))
	for name := range nodes {
		names = append(names, name)
	}
	return names
}

// The icons the sign-in form's own fields carry.
const (
	iconKey  = "key"
	iconMail = "mail"
)
