package config

import (
	"regexp"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/pages"
)

// The users of the form, and the environment variables the file refers to.

// ParseUsers reads `name:hash` entries separated by whitespace (argon2 hashes contain commas, never spaces).
func ParseUsers(raw string) (map[string]string, []string, error) {
	users := map[string]string{}
	var order []string
	for _, entry := range strings.Fields(raw) {
		name, hashed, sep := strings.Cut(entry, ":")
		if !sep || name == "" || hashed == "" {
			short := []rune(entry)
			if len(short) > 12 {
				short = short[:12]
			}
			return nil, nil, errorf("login.users: %s… is not name:hash", pages.PyRepr(string(short)))
		}
		if _, ok := users[name]; !ok {
			order = append(order, name)
		}
		users[name] = hashed
	}
	return users, order, nil
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(\}|:-)`)

// substitute replaces `${NAME}` and, as in a shell, `${NAME:-default}` (for unset or empty; the default may hold another
// reference). A value from the environment is inserted as it is, never expanded again.
func substitute(text string, env map[string]string) (string, error) {
	var out strings.Builder
	at := 0
	for {
		m := envRef.FindStringSubmatchIndex(text[at:])
		if m == nil {
			break
		}
		out.WriteString(text[at : at+m[0]])
		name := text[at+m[2] : at+m[3]]
		closing := text[at+m[4] : at+m[5]]
		at += m[1]
		if closing == "}" {
			v, ok := env[name]
			if !ok {
				return "", errorf("the config file references ${%s}, which is not set", name)
			}
			out.WriteString(v)
			continue
		}
		end, depth := at, 1
		for depth > 0 && end < len(text) {
			switch text[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
			end++
		}
		if depth > 0 {
			return "", errorf("the config file's ${%s:-… has no closing brace", name)
		}
		if v := env[name]; v != "" {
			out.WriteString(v)
		} else {
			d, err := substitute(text[at:end-1], env)
			if err != nil {
				return "", err
			}
			out.WriteString(d)
		}
		at = end
	}
	out.WriteString(text[at:])
	return out.String(), nil
}
