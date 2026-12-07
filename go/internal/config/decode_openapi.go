package config

import (
	"fmt"
	"regexp"
	"strings"
)

// The openapi section, which phase 1 checks but doesn't serve.

// specHeaders checks openapi.headers, and is their names.
func (d *decoder) specHeaders(o *obj) []string {
	var names []string
	v, p, ok := o.optional("headers")
	if !ok {
		return names
	}
	m, good := v.(*Map)
	if !good {
		d.fail(p, "Input should be a valid dictionary")
		return names
	}
	for _, k := range m.Keys {
		names = append(names, strings.TrimPrefix(k, "\x00"))
		d.specHeader(m.Values[k], at(p, k))
	}
	return names
}

// specHeader is one of openapi.headers: a text, or a value with the match that takes the part to use.
func (d *decoder) specHeader(v any, path []string) {
	if _, isText := v.(string); isText {
		return
	}
	if _, isMap := v.(*Map); !isMap {
		d.fail(at(path, "str"), "Input should be a valid string")
		d.fail(at(path, "SpecHeader"), "Input should be a valid dictionary or instance of SpecHeader")
		return
	}
	ho := d.object(v, at(path, "SpecHeader"))
	ho.reqStr("value")
	match := ho.reqStr("match")
	if !ho.done() {
		return
	}
	re, err := regexp.Compile(match)
	if err != nil {
		d.valueError(at(path, "SpecHeader"), fmt.Errorf("match is not a regular expression: %s", err))
	} else if re.NumSubexp() != 1 {
		d.valueError(at(path, "SpecHeader"), fmt.Errorf("match needs exactly one group: the part of the value to use"))
	}
}

// openapi checks the section of OpenAPI mode as the Python service does; phase 1 doesn't serve it.
func (d *decoder) openapi(v any, path []string) *OpenAPI {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	out := &OpenAPI{}
	if v, p, ok := o.required("spec"); ok {
		d.specSource(v, p)
	}
	o.reqStr("api_url")
	o.optStr("name", "")
	if v, p, ok := o.optional("toolsets"); ok && v != nil {
		d.strList(v, p)
	}
	o.optStr("toolset_prefix", "")
	o.optList("never_exposed")
	o.optMap("guides")
	o.optList("overlays")
	out.HeaderNames = d.specHeaders(o)
	for _, name := range []string{"max_file_bytes", "max_upload_bytes"} {
		if v, p, ok := o.optional(name); ok {
			d.atLeast(v, p, 1, "Input should be greater than 0")
		}
	}
	if v, p, ok := o.optional("fetch_hosts"); ok && v != nil {
		if _, isText := v.(string); !isText {
			d.strList(v, p)
		}
	}
	o.optBool("fetch_private", false)
	for _, name := range []string{"read_only", "destructive", "not_destructive", "open_world"} {
		o.optList(name)
	}
	discovery := o.optBool("discovery", false)
	direct := o.optList("direct")
	if v, p, ok := o.optional("redact"); ok {
		d.redact(v, p)
	}
	if o.done() {
		d.direct(path, direct, discovery)
	}
	return out
}

// atLeast is an integer that is no less than least; msg says so when it is.
func (d *decoder) atLeast(v any, path []string, least int64, msg string) {
	if n, good := d.integer(v, path); good && n < least {
		d.fail(path, msg)
	}
}

// direct is the tools openapi.direct names: only with discovery, and none named as a discovery tool.
func (d *decoder) direct(path []string, direct []string, discovery bool) {
	if len(direct) > 0 && !discovery {
		d.valueError(path, fmt.Errorf("openapi.direct needs openapi.discovery: without it every operation is a tool of its own"))
		return
	}
	tools := setOf("search_tools", "call_read", "call_write", "call_destructive")
	if clash := setOf(direct...).intersect(tools); len(clash) > 0 {
		d.valueError(path, fmt.Errorf("openapi.direct names %s, which is the name of a discovery tool", strings.Join(clash.sorted(), ", ")))
	}
}

func (d *decoder) specSource(v any, path []string) {
	o := d.object(v, path)
	if o == nil {
		return
	}
	url, _ := o.optStr("url", "")
	file, _ := o.optStr("file", "")
	versionURL, hasVersion := o.optStr("version_url", "")
	o.optStr("version_field", "version")
	o.optStr("version_header", "")
	template, hasTemplate := o.optStr("template", "")
	bundled, _ := o.optStr("bundled", "")
	if v, p, ok := o.optional("wait"); ok {
		d.number(v, p)
	}
	if !o.done() {
		return
	}
	if !(url != "" || file != "" || (versionURL != "" && template != "") || bundled != "") {
		d.valueError(path, fmt.Errorf("spec needs url, file, version_url with template, or bundled"))
	} else if hasVersion != hasTemplate {
		d.valueError(path, fmt.Errorf("spec.version_url and spec.template go together"))
	}
}

func (d *decoder) redact(v any, path []string) {
	o := d.object(v, path)
	if o == nil {
		return
	}
	remove := o.optList("remove")
	var masked []string
	if v, p, ok := o.optional("mask"); ok {
		masked = d.masks(v, p)
	}
	if !o.done() {
		return
	}
	if both := setOf(remove...).intersect(setOf(masked...)); len(both) > 0 {
		d.valueError(path, fmt.Errorf("%s is both to remove and to mask", strings.Join(both.sorted(), ", ")))
	}
}

// masks is redact.mask: the names of the fields to mask, each with how much of its start and end stays.
func (d *decoder) masks(v any, path []string) []string {
	m, good := v.(*Map)
	if !good {
		d.fail(path, "Input should be a valid dictionary")
		return nil
	}
	var masked []string
	for _, k := range m.Keys {
		masked = append(masked, k)
		d.mask(m.Values[k], at(path, k))
	}
	return masked
}

func (d *decoder) mask(v any, path []string) {
	o := d.object(v, path)
	if o == nil {
		return
	}
	for _, end := range []string{"first", "last"} {
		if v, p, ok := o.optional(end); ok {
			d.atLeast(v, p, 0, "Input should be greater than or equal to 0")
		}
	}
	o.done()
}
