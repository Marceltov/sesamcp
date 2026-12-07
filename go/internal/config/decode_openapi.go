package config

import (
	"fmt"
	"regexp"
	"strings"
)

// The openapi section: the spec, where calls go, and which operations become tools.

// specHeaders is openapi.headers: their names, and each one's value or the match that takes the part to use.
func (d *decoder) specHeaders(o *obj) ([]string, []SpecHeader) {
	var names []string
	var headers []SpecHeader
	v, p, ok := o.optional("headers")
	if !ok {
		return names, headers
	}
	m, good := v.(*Map)
	if !good {
		d.fail(p, "Input should be a valid dictionary")
		return names, headers
	}
	for _, k := range m.Keys {
		name := strings.TrimPrefix(k, "\x00")
		names = append(names, name)
		if h, ok := d.specHeader(name, m.Values[k], at(p, k)); ok {
			headers = append(headers, h)
		}
	}
	return names, headers
}

// specHeader is one of openapi.headers: a text, or a value with the match that takes the part to use.
func (d *decoder) specHeader(name string, v any, path []string) (SpecHeader, bool) {
	if text, isText := v.(string); isText {
		return SpecHeader{Name: name, Value: text}, true
	}
	if _, isMap := v.(*Map); !isMap {
		d.fail(at(path, "str"), "Input should be a valid string")
		d.fail(at(path, "SpecHeader"), "Input should be a valid dictionary or instance of SpecHeader")
		return SpecHeader{}, false
	}
	ho := d.object(v, at(path, "SpecHeader"))
	value := ho.reqStr("value")
	match := ho.reqStr("match")
	if ho.done() {
		re, err := regexp.Compile(match)
		if err != nil {
			d.valueError(at(path, "SpecHeader"), fmt.Errorf("match is not a regular expression: %s", err))
		} else if re.NumSubexp() != 1 {
			d.valueError(at(path, "SpecHeader"), fmt.Errorf("match needs exactly one group: the part of the value to use"))
		}
	}
	return SpecHeader{Name: name, Value: value, Match: match, Pattern: true}, true
}

// openapi reads the section of OpenAPI mode as the Python service does.
func (d *decoder) openapi(v any, path []string) *OpenAPI {
	o := d.object(v, path)
	if o == nil {
		return nil
	}
	out := &OpenAPI{MaxFileBytes: 10 * 1024 * 1024, MaxUploadBytes: 50 * 1024 * 1024}
	if v, p, ok := o.required("spec"); ok {
		out.Spec = d.specSource(v, p)
	}
	out.APIURL = o.reqStr("api_url")
	out.Name, _ = o.optStr("name", "")
	if v, p, ok := o.optional("toolsets"); ok && v != nil {
		out.Toolsets, _ = d.strList(v, p)
		out.HasToolsets = true
		if out.Toolsets == nil {
			out.Toolsets = []string{}
		}
	}
	out.ToolsetPrefix, _ = o.optStr("toolset_prefix", "")
	out.NeverExposed = o.optList("never_exposed")
	out.Guides = o.optMap("guides")
	for _, overlay := range o.optList("overlays") {
		out.Overlays = append(out.Overlays, d.file(overlay))
	}
	out.HeaderNames, out.Headers = d.specHeaders(o)
	d.positive(o, "max_file_bytes", &out.MaxFileBytes)
	d.positive(o, "max_upload_bytes", &out.MaxUploadBytes)
	out.FetchHosts = d.fetchHosts(o)
	out.FetchPrivate = o.optBool("fetch_private", false)
	out.ReadOnly = o.optList("read_only")
	out.Destructive = o.optList("destructive")
	out.NotDestructive = o.optList("not_destructive")
	out.OpenWorld = o.optList("open_world")
	out.Discovery = o.optBool("discovery", false)
	out.Direct = o.optList("direct")
	if v, p, ok := o.optional("redact"); ok {
		out.Remove, out.Mask = d.redact(v, p)
	}
	if o.done() {
		d.direct(path, out.Direct, out.Discovery)
	}
	return out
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

func (d *decoder) specSource(v any, path []string) SpecSource {
	o := d.object(v, path)
	if o == nil {
		return SpecSource{}
	}
	var s SpecSource
	s.URL, _ = o.optStr("url", "")
	file, _ := o.optStr("file", "")
	s.File = d.file(file)
	versionURL, hasVersion := o.optStr("version_url", "")
	s.VersionURL = versionURL
	s.VersionField, _ = o.optStr("version_field", "version")
	s.VersionHeader, _ = o.optStr("version_header", "")
	template, hasTemplate := o.optStr("template", "")
	s.Template = template
	bundled, _ := o.optStr("bundled", "")
	s.Bundled = d.file(bundled)
	s.Wait = 0
	if v, p, ok := o.optional("wait"); ok {
		s.Wait, _ = d.number(v, p)
	}
	if !o.done() {
		return s
	}
	if !(s.URL != "" || file != "" || (versionURL != "" && template != "") || bundled != "") {
		d.valueError(path, fmt.Errorf("spec needs url, file, version_url with template, or bundled"))
	} else if hasVersion != hasTemplate {
		d.valueError(path, fmt.Errorf("spec.version_url and spec.template go together"))
	}
	return s
}

// positive is the number name into into, if it is given and above 0.
func (d *decoder) positive(o *obj, name string, into *int64) {
	if v, p, ok := o.optional(name); ok {
		if n, good := d.integer(v, p); good && n <= 0 {
			d.fail(p, "Input should be greater than 0")
		} else if good {
			*into = n
		}
	}
}

// fetchHosts is openapi.fetch_hosts: a list, or a text with commas; lower case, without blanks.
func (d *decoder) fetchHosts(o *obj) []string {
	var out []string
	v, p, ok := o.optional("fetch_hosts")
	if !ok {
		return out
	}
	var hosts []string
	if text, isText := v.(string); isText || v == nil {
		hosts = strings.Split(text, ",")
	} else {
		hosts, _ = d.strList(v, p)
	}
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// mask is one of redact.mask: how many characters to show at the first and the last end.
func (d *decoder) mask(name string, v any, path []string) *Mask {
	mo := d.object(v, path)
	if mo == nil {
		return nil
	}
	mask := Mask{Name: name}
	d.maskEnd(mo, "first", &mask.First)
	d.maskEnd(mo, "last", &mask.Last)
	mo.done()
	return &mask
}

// maskEnd is how many characters a mask shows at one end, if it says: none below 0.
func (d *decoder) maskEnd(o *obj, name string, into *int) {
	v, p, ok := o.optional(name)
	if !ok {
		return
	}
	if n, good := d.integer(v, p); good && n < 0 {
		d.fail(p, "Input should be greater than or equal to 0")
	} else if good {
		*into = int(n)
	}
}

// masks is redact.mask: the names of the fields to mask, and each one's mask.
func (d *decoder) masks(v any, path []string) ([]string, []Mask) {
	m, good := v.(*Map)
	if !good {
		d.fail(path, "Input should be a valid dictionary")
		return nil, nil
	}
	var masked []string
	var masks []Mask
	for _, k := range m.Keys {
		masked = append(masked, k)
		if mask := d.mask(k, m.Values[k], at(path, k)); mask != nil {
			masks = append(masks, *mask)
		}
	}
	return masked, masks
}

func (d *decoder) redact(v any, path []string) (remove []string, masks []Mask) {
	o := d.object(v, path)
	if o == nil {
		return nil, nil
	}
	remove = o.optList("remove")
	var masked []string
	if v, p, ok := o.optional("mask"); ok {
		masked, masks = d.masks(v, p)
	}
	if !o.done() {
		return remove, masks
	}
	if both := setOf(remove...).intersect(setOf(masked...)); len(both) > 0 {
		d.valueError(path, fmt.Errorf("%s is both to remove and to mask", strings.Join(both.sorted(), ", ")))
	}
	return remove, masks
}
