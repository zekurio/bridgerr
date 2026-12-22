package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Login is for apps that have no lasting API credentials: bridgerr posts a
// username and password and keeps the token or the cookies it gets.
type Login struct {
	Path string `yaml:"path"`
	JSON *Body  `yaml:"json"`
	Form *Body  `yaml:"form"`

	// Token is where the JSON answer has the token, e.g. "data.token". It is
	// sent as Header, after Prefix.
	Token  string  `yaml:"token"`
	Header string  `yaml:"header"`
	Prefix *string `yaml:"prefix"`
	// Cookies keeps the cookies the login sets instead.
	Cookies bool `yaml:"cookies"`
}

// Body is an object in which { file: … }, { env: … }, { credential: … } and
// { value: … } stand for a secret.
type Body struct {
	// fields holds what YAML has: maps, lists and scalars, and *Secret.
	fields map[string]any
}

func (b *Body) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: must be a mapping of fields to values", n.Line)
	}
	v, err := bodyValue(n, false)
	if err != nil {
		return err
	}
	b.fields = v.(map[string]any)
	return nil
}

func bodyValue(n *yaml.Node, secrets bool) (any, error) {
	switch n.Kind {
	case yaml.AliasNode:
		return bodyValue(n.Alias, secrets)
	case yaml.SequenceNode:
		list := make([]any, len(n.Content))
		for i, c := range n.Content {
			v, err := bodyValue(c, true)
			if err != nil {
				return nil, err
			}
			list[i] = v
		}
		return list, nil
	case yaml.MappingNode:
		if secrets && len(n.Content) == 2 {
			switch n.Content[0].Value {
			case "file", "env", "credential", "value":
				s := &Secret{}
				return s, s.UnmarshalYAML(n)
			}
		}
		m := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			v, err := bodyValue(n.Content[i+1], true)
			if err != nil {
				return nil, err
			}
			m[n.Content[i].Value] = v
		}
		return m, nil
	}
	if n.Tag == "!!timestamp" {
		return n.Value, nil // JSON has no dates, so this is the text as written
	}
	var v any
	err := n.Decode(&v)
	return v, err
}

// each calls f for every scalar, with its path and the name of its field.
func (b *Body) each(f func(path, name string, v any)) {
	if b == nil {
		return
	}
	var walk func(path, name string, v any)
	walk = func(path, name string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				walk(path+"."+k, k, x[k])
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), name, e)
			}
		default:
			f(path, name, v)
		}
	}
	walk("", "", b.fields)
}

// Secrets returns the values in the body that must not be shown. They have to
// be resolved.
func (l *Login) Secrets() (out []string) {
	for _, b := range []*Body{l.JSON, l.Form} {
		b.each(func(_, field string, v any) {
			if s, ok := v.(*Secret); ok {
				out = append(out, s.MustValue())
			} else if s, ok := v.(string); ok && CarriesCredential(field) {
				out = append(out, s)
			}
		})
	}
	return out
}

func resolveBody(v any) (any, error) {
	switch x := v.(type) {
	case *Secret:
		return x.Resolve()
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			r, err := resolveBody(e)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r, err := resolveBody(e)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	}
	return v, nil
}

// Request returns the body of the login request and its content type, with
// the secrets in it.
func (l *Login) Request() (body []byte, contentType string, err error) {
	if l.Form == nil {
		v, err := resolveBody(l.JSON.fields)
		if err != nil {
			return nil, "", fmt.Errorf("json.%w", err)
		}
		body, err = json.Marshal(v)
		return body, "application/json", err
	}
	form := url.Values{}
	for k, v := range l.Form.fields {
		v, err := resolveBody(v)
		if err != nil {
			return nil, "", fmt.Errorf("form.%s: %w", k, err)
		}
		if v != nil {
			form.Set(k, fmt.Sprint(v))
		}
	}
	return []byte(form.Encode()), "application/x-www-form-urlencoded", nil
}

// checkPath checks a path below base_url. The connector holds every request,
// this one too, to stricter rules.
func checkPath(p string) error {
	switch {
	case p == "":
		return errors.New("is required")
	case !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "://"):
		return errors.New(`must be a path below base_url that starts with "/"`)
	case strings.ContainsAny(p, " \t\r\n\\#") || slices.Contains(strings.Split(p, "/"), ".."):
		return errors.New(`must not contain spaces, "\", "#" or ".."`)
	}
	return nil
}

// validate checks the login block at path p of a connection with headers.
func (l *Login) validate(p string, headers map[string]*Secret, errf, warnf func(path, format string, a ...any), secret func(path string, s *Secret, required bool)) {
	if err := checkPath(l.Path); err != nil {
		errf(p+".path", "%v", err)
	}
	if (l.JSON == nil) == (l.Form == nil) {
		errf(p, "needs the fields to log in with, as either json or form")
	}
	name := "json"
	if l.Form != nil {
		name = "form"
	}
	for _, body := range []*Body{l.JSON, l.Form} {
		body.each(func(path, field string, v any) {
			path = p + "." + name + path
			if s, ok := v.(*Secret); ok {
				secret(path, s, true)
			} else if s, ok := v.(string); ok && s != "" && CarriesCredential(field) {
				warnf(path, inlineSecret)
			}
		})
	}
	if l.Form != nil {
		for _, k := range slices.Sorted(maps.Keys(l.Form.fields)) {
			switch l.Form.fields[k].(type) {
			case map[string]any, []any:
				errf(p+".form."+k, "must be a single value")
			}
		}
	}
	if (l.Token == "") == !l.Cookies {
		errf(p, "needs either token (where the answer has it) or cookies: true")
	}
	if l.Cookies && (l.Header != "" || l.Prefix != nil) {
		errf(p, "header and prefix belong to token, not to cookies")
	}
	sets := "Authorization"
	if l.Cookies {
		sets = "Cookie"
	} else if l.Header != "" {
		sets = l.Header
	}
	for h := range headers {
		if strings.EqualFold(h, sets) {
			errf(p, "sends its credentials as the header %s, which headers has too", sets)
		}
	}
	if strings.Contains("."+l.Token+".", "..") && l.Token != "" {
		errf(p+".token", `must name fields with dots between them, e.g. "data.token"`)
	}
	if strings.ContainsAny(l.Header, " \t\r\n:") {
		errf(p+".header", "is not a header name")
	}
}
