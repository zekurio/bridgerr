package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that unmarshals from YAML strings like "10s".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a string like \"10s\"", n.Line)
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q (use e.g. \"10s\", \"2m\", \"12h\", \"30d\")", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// ParseDuration is time.ParseDuration plus a "d" (24 hours) unit for whole
// days, e.g. "180d".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 || n > 36500 {
			return 0, fmt.Errorf("invalid number of days %q", days)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func (d Duration) Std() time.Duration { return time.Duration(d) }

// ByteSize is a number of bytes that unmarshals from "32MiB", "64MB" or a
// plain integer.
type ByteSize int64

func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: size must be a scalar like \"32MiB\"", n.Line)
	}
	v, err := ParseByteSize(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*b = ByteSize(v)
	return nil
}

// ParseByteSize parses "32MiB", "32M", "64MB", "1GiB", "4096".
func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty size")
	}
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9') {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	unit := strings.ToLower(strings.TrimSpace(s[i:]))
	var mult int64
	switch unit {
	case "", "b":
		mult = 1
	case "k", "kib":
		mult = 1 << 10
	case "kb":
		mult = 1000
	case "m", "mib":
		mult = 1 << 20
	case "mb":
		mult = 1000 * 1000
	case "g", "gib":
		mult = 1 << 30
	case "gb":
		mult = 1000 * 1000 * 1000
	default:
		return 0, fmt.Errorf("invalid size unit in %q (use KiB, MiB, GiB)", s)
	}
	return n * mult, nil
}

// Secret is a value that should not live in the config file. In YAML it is
// either a mapping naming a source —
//
//	token: { file: /run/secrets/scim-token }
//	token: { env: BRIDGERR_SCIM_TOKEN }
//	token: { credential: scim-token }   # systemd LoadCredential=
//
// — or, discouraged, a literal string.
type Secret struct {
	File       string
	Env        string
	Credential string
	Literal    string

	set      bool
	resolved bool
	value    string
}

func (s *Secret) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		s.Literal = n.Value
		s.set = true
		return nil
	case yaml.MappingNode:
		var m struct {
			File       string `yaml:"file"`
			Env        string `yaml:"env"`
			Credential string `yaml:"credential"`
			Value      string `yaml:"value"`
		}
		dec := *n
		if err := dec.Decode(&m); err != nil {
			return err
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			switch n.Content[i].Value {
			case "file", "env", "credential", "value":
			default:
				return fmt.Errorf("line %d: unknown secret source %q (use file, env or credential)", n.Content[i].Line, n.Content[i].Value)
			}
		}
		count := 0
		for _, v := range []string{m.File, m.Env, m.Credential, m.Value} {
			if v != "" {
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("line %d: a secret needs exactly one of file, env, credential", n.Line)
		}
		s.File, s.Env, s.Credential, s.Literal = m.File, m.Env, m.Credential, m.Value
		s.set = true
		return nil
	default:
		return fmt.Errorf("line %d: a secret must be a string or a mapping with file/env/credential", n.Line)
	}
}

// NewLiteralSecret builds a Secret holding v (used by tests and tooling).
func NewLiteralSecret(v string) Secret {
	return Secret{Literal: v, set: v != "", resolved: true, value: v}
}

// IsSet reports whether the secret was configured at all.
func (s *Secret) IsSet() bool { return s != nil && s.set }

// Source describes where the secret comes from, without revealing it.
func (s *Secret) Source() string {
	switch {
	case s == nil || !s.set:
		return "unset"
	case s.File != "":
		return "file " + s.File
	case s.Env != "":
		return "env " + s.Env
	case s.Credential != "":
		return "credential " + s.Credential
	default:
		return "inline value"
	}
}

// Resolve loads the secret from its source. The result is cached.
// rebase makes a relative file path relative to dir (the config directory).
func (s *Secret) rebase(dir string) {
	if s != nil && s.File != "" && !filepath.IsAbs(s.File) {
		s.File = filepath.Join(dir, s.File)
	}
}

func (s *Secret) Resolve() (string, error) {
	if s == nil || !s.set {
		return "", nil
	}
	if s.resolved {
		return s.value, nil
	}
	var v string
	switch {
	case s.File != "":
		b, err := os.ReadFile(s.File)
		if err != nil {
			return "", fmt.Errorf("read secret file: %w", err)
		}
		v = strings.TrimRight(string(b), "\r\n")
	case s.Env != "":
		val, ok := os.LookupEnv(s.Env)
		if !ok {
			return "", fmt.Errorf("environment variable %s is not set", s.Env)
		}
		v = val
	case s.Credential != "":
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return "", fmt.Errorf("credential %q requested but $CREDENTIALS_DIRECTORY is not set (systemd LoadCredential=)", s.Credential)
		}
		if strings.ContainsAny(s.Credential, "/\\") || s.Credential == ".." {
			return "", fmt.Errorf("invalid credential name %q", s.Credential)
		}
		b, err := os.ReadFile(filepath.Join(dir, s.Credential))
		if err != nil {
			return "", fmt.Errorf("read credential: %w", err)
		}
		v = strings.TrimRight(string(b), "\r\n")
	default:
		v = s.Literal
	}
	if v == "" {
		return "", errors.New("secret is empty")
	}
	s.value, s.resolved = v, true
	return v, nil
}

// MustValue returns the resolved value; it is empty when the secret is unset
// or Resolve has not succeeded.
func (s *Secret) MustValue() string {
	if s == nil {
		return ""
	}
	return s.value
}

// Binding maps the name a script sees (`ctx.conn.<Alias>`) to a connection.
type Binding struct {
	Alias      string
	Connection string
}

// Bindings unmarshals from a list of connection names or an alias mapping:
//
//	connections: [invidious_db]
//	connections: { db: invidious_db }
type Bindings []Binding

func (b *Bindings) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: connection names must be strings", c.Line)
			}
			*b = append(*b, Binding{Alias: c.Value, Connection: c.Value})
		}
		return nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: connection alias %q must map to a connection name", v.Line, k.Value)
			}
			*b = append(*b, Binding{Alias: k.Value, Connection: v.Value})
		}
		return nil
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return nil
		}
		*b = append(*b, Binding{Alias: n.Value, Connection: n.Value})
		return nil
	}
	return fmt.Errorf("line %d: connections must be a list or a mapping", n.Line)
}
