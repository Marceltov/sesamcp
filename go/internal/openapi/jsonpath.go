package openapi

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/marceltov/sesamcp/go/internal/jsonv"
)

// The JSONPath overlays use: `$`, `.name`, `['name']`, `[0]`, `*`, `..name`, unions of names or indexes, and filters
// `[?(@.a.b == 'x')]` with ==, !=, <, <=, >, >=, a path alone (it exists), !, && and ||.

// match is a node a path found, with where it stands so it can be removed.
type match struct {
	value  any
	parent any // *jsonv.Object or the list; nil for the root
	key    string
	index  int
}

type step struct {
	kind    string // "name", "index", "wild", "deep", "filter"
	names   []string
	indexes []int
	filter  expr
}

type pathError struct{ msg string }

func (e *pathError) Error() string { return e.msg }

func perr(format string, a ...any) error { return &pathError{fmt.Sprintf(format, a...)} }

// compilePath reads a JSONPath.
func compilePath(text string) ([]step, error) {
	p := &parser{s: strings.TrimSpace(text)}
	if !p.eat("$") {
		return nil, perr("a path starts with $")
	}
	var steps []step
	for p.i < len(p.s) {
		st, err := p.step()
		if err != nil {
			return nil, err
		}
		steps = append(steps, st...)
	}
	return steps, nil
}

type parser struct {
	s string
	i int
}

func (p *parser) eat(t string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.i:], t) {
		p.i += len(t)
		return true
	}
	return false
}

func (p *parser) space() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *parser) ident() string {
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '.' || c == '[' || c == ']' || c == ' ' || c == '=' || c == '!' || c == '<' || c == '>' || c == '&' || c == '|' || c == ')' || c == '(' {
			break
		}
		p.i++
	}
	return p.s[start:p.i]
}

func (p *parser) step() ([]step, error) {
	switch {
	case strings.HasPrefix(p.s[p.i:], ".."):
		p.i += 2
		return p.deep()
	case strings.HasPrefix(p.s[p.i:], "."):
		p.i++
		if p.eat("*") {
			return []step{{kind: stepWild}}, nil
		}
		name := p.ident()
		if name == "" {
			return nil, perr("a name after . at %d", p.i)
		}
		return []step{{kind: stepName, names: []string{name}}}, nil
	case strings.HasPrefix(p.s[p.i:], "["):
		p.i++
		p.space()
		return p.bracket()
	}
	return nil, perr("unexpected %q at %d", p.s[p.i:p.i+1], p.i)
}

// deep is what follows ..: a bracket, a wildcard or a name, at any depth.
func (p *parser) deep() ([]step, error) {
	if p.i < len(p.s) && p.s[p.i] == '[' {
		sub, err := p.step()
		if err != nil {
			return nil, err
		}
		return append([]step{{kind: stepDeep}}, sub...), nil
	}
	if p.eat("*") {
		return []step{{kind: stepDeep}, {kind: stepWild}}, nil
	}
	name := p.ident()
	if name == "" {
		return nil, perr("a name after .. at %d", p.i)
	}
	return []step{{kind: stepDeep}, {kind: stepName, names: []string{name}}}, nil
}

// bracket is what follows [: a wildcard, a filter, or names and indexes.
func (p *parser) bracket() ([]step, error) {
	if p.eat("*") {
		if !p.eat("]") {
			return nil, perr("] expected at %d", p.i)
		}
		return []step{{kind: stepWild}}, nil
	}
	if p.eat("?") {
		return p.filter()
	}
	var st step
	for {
		p.space()
		if p.i >= len(p.s) {
			return nil, perr("] expected at the end")
		}
		if err := p.selector(&st); err != nil {
			return nil, err
		}
		if p.eat(",") {
			continue
		}
		if p.eat("]") {
			break
		}
		return nil, perr("] expected at %d", p.i)
	}
	return []step{st}, nil
}

// filter is [?(…)], the [? read already.
func (p *parser) filter() ([]step, error) {
	paren := p.eat("(")
	e, err := p.or()
	if err != nil {
		return nil, err
	}
	if paren && !p.eat(")") {
		return nil, perr(") expected at %d", p.i)
	}
	if !p.eat("]") {
		return nil, perr("] expected at %d", p.i)
	}
	return []step{{kind: "filter", filter: e}}, nil
}

// selector is one name or index of a bracket, added to st.
func (p *parser) selector(st *step) error {
	if c := p.s[p.i]; c == '\'' || c == '"' {
		text, err := p.quoted()
		if err != nil {
			return err
		}
		st.kind = stepName
		st.names = append(st.names, text)
		return nil
	}
	start := p.i
	for p.i < len(p.s) && (p.s[p.i] == '-' || (p.s[p.i] >= '0' && p.s[p.i] <= '9')) {
		p.i++
	}
	n, err := strconv.Atoi(p.s[start:p.i])
	if err != nil {
		return perr("a name or number expected at %d", start)
	}
	st.kind = "index"
	st.indexes = append(st.indexes, n)
	return nil
}

func (p *parser) quoted() (string, error) {
	q := p.s[p.i]
	p.i++
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '\\' && p.i+1 < len(p.s) {
			b.WriteByte(p.s[p.i+1])
			p.i += 2
			continue
		}
		if c == q {
			p.i++
			return b.String(), nil
		}
		b.WriteByte(c)
		p.i++
	}
	return "", perr("an unclosed quote")
}

// -- filters --

type expr func(node any) any

func (p *parser) or() (expr, error) {
	left, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.eat("||") {
		right, err := p.and()
		if err != nil {
			return nil, err
		}
		l := left
		left = func(n any) any { return truthy(l(n)) || truthy(right(n)) }
	}
	return left, nil
}

func (p *parser) and() (expr, error) {
	left, err := p.compare()
	if err != nil {
		return nil, err
	}
	for p.eat("&&") {
		right, err := p.compare()
		if err != nil {
			return nil, err
		}
		l := left
		left = func(n any) any { return truthy(l(n)) && truthy(right(n)) }
	}
	return left, nil
}

type missing struct{}

func truthy(v any) bool {
	switch t := v.(type) {
	case missing, nil:
		return false
	case bool:
		return t
	}
	return true
}

func (p *parser) compare() (expr, error) {
	left, err := p.operand()
	if err != nil {
		return nil, err
	}
	for _, op := range []string{"==", "!=", "<=", ">=", "<", ">"} {
		if p.eat(op) {
			right, err := p.operand()
			if err != nil {
				return nil, err
			}
			return func(n any) any { return compared(left(n), right(n), op) }, nil
		}
	}
	return left, nil
}

func compared(a, b any, op string) bool {
	if _, ok := a.(missing); ok {
		return false
	}
	if _, ok := b.(missing); ok {
		return false
	}
	switch op {
	case "==":
		return jsonv.Equal(a, b)
	case "!=":
		return !jsonv.Equal(a, b)
	}
	if x, ok := a.(jsonv.Number); ok {
		if y, ok := b.(jsonv.Number); ok {
			f, _ := x.Float64()
			g, _ := y.Float64()
			return order(f < g, f == g, op)
		}
	}
	if x, ok := a.(string); ok {
		if y, ok := b.(string); ok {
			return order(x < y, x == y, op)
		}
	}
	return false
}

func order(less, same bool, op string) bool {
	switch op {
	case "<":
		return less
	case "<=":
		return less || same
	case ">":
		return !less && !same
	}
	return !less
}

func (p *parser) operand() (expr, error) {
	p.space()
	if p.i >= len(p.s) {
		return nil, perr("an operand expected at the end")
	}
	switch c := p.s[p.i]; {
	case c == '!':
		p.i++
		e, err := p.operand()
		if err != nil {
			return nil, err
		}
		return func(n any) any { return !truthy(e(n)) }, nil
	case c == '(':
		p.i++
		e, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.eat(")") {
			return nil, perr(") expected at %d", p.i)
		}
		return e, nil
	case c == '@':
		p.i++
		return p.current()
	case c == '\'' || c == '"':
		text, err := p.quoted()
		if err != nil {
			return nil, err
		}
		return func(any) any { return text }, nil
	}
	return p.literal()
}

// current is a path from the current node (`@.a.b`): the first value it finds, or missing.
func (p *parser) current() (expr, error) {
	var steps []step
	for p.i < len(p.s) && (p.s[p.i] == '.' || p.s[p.i] == '[') {
		st, err := p.step()
		if err != nil {
			return nil, err
		}
		steps = append(steps, st...)
	}
	return func(n any) any {
		found := find(steps, n)
		if len(found) == 0 {
			return missing{}
		}
		return found[0].value
	}, nil
}

// literal is true, false, null or a number.
func (p *parser) literal() (expr, error) {
	word := p.ident()
	switch word {
	case textTrue:
		return func(any) any { return true }, nil
	case textFalse:
		return func(any) any { return false }, nil
	case textNull:
		return func(any) any { return nil }, nil
	}
	if _, err := strconv.ParseFloat(word, 64); err == nil {
		n := jsonv.PyNumber(jsonv.Number(word))
		return func(any) any { return n }, nil
	}
	return nil, perr("an operand expected at %d", p.i)
}

// -- finding --

func find(steps []step, root any) []match {
	current := []match{{value: root}}
	for i := 0; i < len(steps); i++ {
		st := steps[i]
		var next []match
		if st.kind == stepDeep {
			for _, m := range current {
				next = append(next, descend(m)...)
			}
			current = next
			continue
		}
		for _, m := range current {
			next = append(next, apply(st, m.value)...)
		}
		current = next
	}
	return current
}

// descend is the node and everything under it.
func descend(m match) []match {
	kids := children(m.value)
	out := make([]match, 0, 1+len(kids))
	out = append(out, m)
	for _, c := range kids {
		out = append(out, descend(c)...)
	}
	return out
}

func children(v any) []match {
	var out []match
	switch t := v.(type) {
	case *jsonv.Object:
		for _, k := range t.Names() {
			out = append(out, match{value: t.Values[k], parent: t, key: k})
		}
	case []any:
		for i, x := range t {
			out = append(out, match{value: x, parent: t, index: i})
		}
	}
	return out
}

func apply(st step, v any) []match {
	var out []match
	switch st.kind {
	case stepWild:
		return children(v)
	case stepName:
		if o, ok := v.(*jsonv.Object); ok {
			return named(st.names, o)
		}
	case "index":
		if l, ok := v.([]any); ok {
			return indexed(st.indexes, l)
		}
	case "filter":
		for _, c := range children(v) {
			if truthy(st.filter(c.value)) {
				out = append(out, c)
			}
		}
	}
	return out
}

// named is the object's fields of those names that it has.
func named(names []string, o *jsonv.Object) []match {
	var out []match
	for _, k := range names {
		if o.Has(k) {
			out = append(out, match{value: o.Values[k], parent: o, key: k})
		}
	}
	return out
}

// indexed is the list's items at those indexes (negative ones count from the end) that it has.
func indexed(indexes []int, l []any) []match {
	var out []match
	for _, n := range indexes {
		if n < 0 {
			n += len(l)
		}
		if n >= 0 && n < len(l) {
			out = append(out, match{value: l[n], parent: l, index: n})
		}
	}
	return out
}
