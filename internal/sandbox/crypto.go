package sandbox

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // apps with legacy hashes need it
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // apps with legacy hashes need it
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strconv"
	"strings"

	"github.com/zekurio/bridgerr/internal/connector"
)

// ---------------------------------------------------------------------------
// secrets a run must not log
// ---------------------------------------------------------------------------

// Bounds on what a run may generate. Every value is remembered for redaction,
// so a script in a loop would otherwise grow the host's memory, not its own.
const (
	maxTracked     = 1000
	maxTrackedSize = 1 << 20
	// maxTaintScan is the longest input checked for secrets inside it.
	maxTaintScan = 64 << 10
)

func (r *run) remember(text ...string) error {
	for _, s := range text {
		if len(s) < minRedactLen {
			continue
		}
		r.secrets = append(r.secrets, s)
		if r.tracked += r.known.add(s); len(r.known.values) > maxTracked || r.tracked > maxTrackedSize {
			return errors.New("the hook generated too many secrets in one run")
		}
	}
	return nil
}

// secretText hands a generated value to the script and remembers it, so it
// can be scrubbed from logs and error messages.
func (r *run) secretText(v string) (any, error) {
	if err := r.remember(v); err != nil {
		return nil, err
	}
	return v, nil
}

// secretData is secretText for raw bytes, which are recognised in the text
// encodings a script is likely to print them in.
func (r *run) secretData(b []byte, encoding string) (any, error) {
	if len(b) >= minRedactLen {
		if err := r.remember(hex.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b)); err != nil {
			return nil, err
		}
		if url := base64.RawURLEncoding.EncodeToString(b); url != r.secrets[len(r.secrets)-1] {
			if err := r.remember(url); err != nil {
				return nil, err
			}
		}
		r.secretBytes = append(r.secretBytes, bytes.Clone(b))
	}
	return encodeBytes(b, encoding)
}

// tainted reports whether data contains a generated secret, so that a hash
// or an encoding of it is one too.
func (r *run) tainted(data []byte) bool {
	if len(data) > maxTaintScan {
		return false
	}
	for _, s := range r.secrets {
		if bytes.Contains(data, []byte(s)) {
			return true
		}
	}
	for _, b := range r.secretBytes {
		if bytes.Contains(data, b) {
			return true
		}
	}
	return false
}

// output returns b in the encoding the script asked for, remembered when it
// is secret.
func (r *run) output(b []byte, encoding string, secret bool) (any, error) {
	if secret {
		return r.secretData(b, encoding)
	}
	return encodeBytes(b, encoding)
}

// ---------------------------------------------------------------------------
// arguments
// ---------------------------------------------------------------------------

func encodeBytes(b []byte, encoding string) (any, error) {
	switch encoding {
	case "", "hex":
		return hex.EncodeToString(b), nil
	case "base64":
		return base64.StdEncoding.EncodeToString(b), nil
	case "base64url":
		return base64.RawURLEncoding.EncodeToString(b), nil
	case "bytes":
		return map[string]any{connector.BytesKey: base64.StdEncoding.EncodeToString(b)}, nil
	}
	return nil, errors.New("encoding must be hex, base64, base64url or bytes")
}

// decodeText is the reverse. Padding is optional; anything else that does not
// belong is an error, because a silently shortened key is worse than none.
func decodeText(s, encoding string) ([]byte, error) {
	var b []byte
	var err error
	switch encoding {
	case "hex":
		b, err = hex.DecodeString(s)
	case "base64":
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	case "base64url":
		b, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	default:
		return nil, errors.New("encoding must be hex, base64 or base64url")
	}
	if err != nil || strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("the text is not valid %s", encoding)
	}
	return b, nil
}

// keyHandle is the single property of a `ctx.keys.<name>` handle.
const keyHandle = "$key"

// keyArg accepts key material from the script (a string or Uint8Array) or a
// handle to one of the service's keys ({"$key": name}), which only the host
// can turn into bytes. held reports the latter.
func (r *run) keyArg(v any) (key []byte, held bool, err error) {
	if m, ok := v.(map[string]any); ok {
		if name, ok := m[keyHandle].(string); ok && len(m) == 1 {
			key, ok := r.inv.Keys[name]
			if !ok {
				return nil, false, fmt.Errorf("key %q is not bound to this service", name)
			}
			return key, true, nil
		}
	}
	key, err = bytesArg(v, "key")
	return key, false, err
}

// bytesArg accepts a JS string or a Uint8Array ({"$bytes": base64}).
func bytesArg(v any, what string) ([]byte, error) {
	switch x := v.(type) {
	case string:
		return []byte(x), nil
	case map[string]any:
		if s, ok := x[connector.BytesKey].(string); ok && len(x) == 1 {
			b, err := base64.StdEncoding.DecodeString(s)
			if err == nil {
				return b, nil
			}
		}
	}
	return nil, fmt.Errorf("%s must be a string or Uint8Array", what)
}

func intArg(n json.Number, what string, min, max int) (int, error) {
	if n == "" {
		return 0, fmt.Errorf("%s is required", what)
	}
	i, err := strconv.Atoi(n.String())
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil || f != float64(int(f)) {
			return 0, fmt.Errorf("%s must be an integer", what)
		}
		i = int(f)
	}
	if i < min || i > max {
		return 0, fmt.Errorf("%s must be between %d and %d", what, min, max)
	}
	return i, nil
}

// intOr is intArg with a default for an option that was left out.
func intOr(n json.Number, what string, def, min, max int) (int, error) {
	if n == "" {
		return def, nil
	}
	return intArg(n, what, min, max)
}

var hashes = map[string]func() hash.Hash{"sha256": sha256.New, "sha512": sha512.New, "sha1": sha1.New, "md5": md5.New}

func hashArg(name string) (func() hash.Hash, error) {
	h, ok := hashes[name]
	if !ok {
		return nil, fmt.Errorf("hash must be sha256, sha512, sha1 or md5, not %q", name)
	}
	return h, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, errors.New("system random source failed")
	}
	return b, nil
}

// ---------------------------------------------------------------------------
// operations
// ---------------------------------------------------------------------------

func (r *run) cryptoOp(op string, payload []byte) (any, error) {
	switch op {
	case "crypto.randomPassword":
		var p passwordOptions
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		pw, err := randomPassword(p)
		if err != nil {
			return nil, err
		}
		return r.secretText(pw)

	case "crypto.randomHex", "crypto.randomBase64Url", "crypto.randomBytes":
		var p struct {
			N json.Number `json:"n"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		n, err := intArg(p.N, "n", 1, 1024)
		if err != nil {
			return nil, err
		}
		b, err := randomBytes(n)
		if err != nil {
			return nil, err
		}
		switch op {
		case "crypto.randomHex":
			return r.secretData(b, "hex")
		case "crypto.randomBase64Url":
			return r.secretData(b, "base64url")
		}
		return r.secretData(b, "bytes")

	case "crypto.randomUUID":
		b, err := randomBytes(16)
		if err != nil {
			return nil, err
		}
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil

	case "crypto.hash":
		var p struct {
			Hash     string `json:"hash"`
			Data     any    `json:"data"`
			Encoding string `json:"encoding"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		newHash, err := hashArg(p.Hash)
		if err != nil {
			return nil, err
		}
		data, err := bytesArg(p.Data, "data")
		if err != nil {
			return nil, err
		}
		h := newHash()
		h.Write(data)
		return r.output(h.Sum(nil), p.Encoding, r.tainted(data))

	case "crypto.hmac":
		var p struct {
			Hash     string `json:"hash"`
			Key      any    `json:"key"`
			Data     any    `json:"data"`
			Encoding string `json:"encoding"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		newHash, err := hashArg(p.Hash)
		if err != nil {
			return nil, err
		}
		key, held, err := r.keyArg(p.Key)
		if err != nil {
			return nil, err
		}
		data, err := bytesArg(p.Data, "data")
		if err != nil {
			return nil, err
		}
		mac := hmac.New(newHash, key)
		mac.Write(data)
		// A signature made with one of the service's keys is a credential.
		return r.output(mac.Sum(nil), p.Encoding, held || r.tainted(data) || r.tainted(key))

	case "crypto.timingSafeEqual":
		var p struct {
			A any `json:"a"`
			B any `json:"b"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		a, err := bytesArg(p.A, "a")
		if err != nil {
			return nil, err
		}
		b, err := bytesArg(p.B, "b")
		if err != nil {
			return nil, err
		}
		return subtle.ConstantTimeCompare(a, b) == 1, nil

	case "crypto.encode":
		var p struct {
			Encoding string `json:"encoding"`
			Data     any    `json:"data"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		data, err := bytesArg(p.Data, "data")
		if err != nil {
			return nil, err
		}
		text, err := encodeBytes(data, p.Encoding)
		if s, ok := text.(string); ok && r.tainted(data) {
			return r.secretText(s)
		}
		return text, err

	case "crypto.decode":
		var p struct {
			Encoding string `json:"encoding"`
			Text     string `json:"text"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		b, err := decodeText(p.Text, p.Encoding)
		if err != nil {
			return nil, err
		}
		return r.output(b, "bytes", r.tainted([]byte(p.Text)))
	}
	return r.passwordOp(op, payload)
}

type passwordOptions struct {
	Length    json.Number `json:"length"`
	Lower     *bool       `json:"lower"`
	Upper     *bool       `json:"upper"`
	Digits    *bool       `json:"digits"`
	Symbols   *bool       `json:"symbols"`
	SymbolSet *string     `json:"symbolSet"`
	Charset   *string     `json:"charset"`
}

const (
	lowerSet   = "abcdefghijklmnopqrstuvwxyz"
	upperSet   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitSet   = "0123456789"
	defSymbols = "!@#$%^&*-_=+"
)

func pick(set []rune) (rune, error) {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, errors.New("system random source failed")
	}
	return set[i.Int64()], nil
}

// randomPassword draws uniformly from the chosen alphabet and guarantees at
// least one character of every enabled class.
func randomPassword(o passwordOptions) (string, error) {
	length := 24
	if o.Length != "" {
		var err error
		if length, err = intArg(o.Length, "length", 4, 256); err != nil {
			return "", err
		}
	}
	if o.Charset != nil {
		set := dedupeRunes(*o.Charset)
		if len(set) < 2 {
			return "", errors.New("charset needs at least 2 distinct characters")
		}
		out := make([]rune, length)
		for i := range out {
			c, err := pick(set)
			if err != nil {
				return "", err
			}
			out[i] = c
		}
		return string(out), nil
	}
	on := func(b *bool, def bool) bool {
		if b == nil {
			return def
		}
		return *b
	}
	var classes [][]rune
	if on(o.Lower, true) {
		classes = append(classes, []rune(lowerSet))
	}
	if on(o.Upper, true) {
		classes = append(classes, []rune(upperSet))
	}
	if on(o.Digits, true) {
		classes = append(classes, []rune(digitSet))
	}
	if on(o.Symbols, false) {
		syms := defSymbols
		if o.SymbolSet != nil {
			syms = *o.SymbolSet
		}
		set := dedupeRunes(syms)
		if len(set) == 0 {
			return "", errors.New("symbolSet is empty")
		}
		classes = append(classes, set)
	}
	if len(classes) == 0 {
		return "", errors.New("at least one character class must be enabled")
	}
	var all []rune
	for _, c := range classes {
		all = append(all, c...)
	}
	out := make([]rune, length)
	for i := range out {
		var set []rune
		if i < len(classes) {
			set = classes[i] // one guaranteed character per class…
		} else {
			set = all
		}
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		out[i] = c
	}
	// …then shuffle so their positions are not predictable (Fisher–Yates).
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", errors.New("system random source failed")
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

func dedupeRunes(s string) []rune {
	seen := map[rune]bool{}
	var out []rune
	for _, c := range s {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}
