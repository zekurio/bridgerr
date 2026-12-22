package sandbox

import (
	"context"
	"crypto/pbkdf2"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHashesAndCodecs(t *testing.T) {
	runJS(t, `
	const c = ctx.crypto;
	eq(c.sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	eq(c.sha1("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
	eq(c.md5("abc"), "900150983cd24fb0d6963f7d28e17f72");
	eq(c.sha512("abc").slice(0, 32), "ddaf35a193617abacc417349ae204131");
	eq(c.sha1("abc", "base64"), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
	eq(c.sha1("abc", "base64url"), "qZk-NkcGgWq6PiVxeFDCbJzQ2J0");
	eq(Array.from(c.md5("abc", "bytes")).slice(0, 3), [0x90, 0x01, 0x50]);
	eq(c.sha256("é"), c.sha256(new TextEncoder().encode("é")), "text is hashed as UTF-8");
	throws(() => c.sha256("abc", "b64"), "encoding must be one of");
	throws(() => c.sha256(5), "data must be a string or Uint8Array, not a number");

	// RFC 4231 test case 2, RFC 2202 test case 2
	const data = "what do ya want for nothing?";
	eq(c.hmac("sha256", "Jefe", data), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
	eq(c.hmac("sha1", "Jefe", data), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
	eq(c.hmac("md5", "Jefe", data), "750c783e6ab0b503eaa86e310a5db738");
	eq(c.hmac("sha512", "Jefe", data).slice(0, 32), "164b7a7bfcf819e2e395fbe73b56e0a3");
	eq(c.hmacSha256("Jefe", data), c.hmac("sha256", "Jefe", data));
	throws(() => c.hmac("sha3", "k", ""), "hash must be sha256, sha512, sha1 or md5");

	eq(c.hex.encode("hi"), "6869");
	eq(Array.from(c.hex.decode("68FF")), [0x68, 255]);
	eq(c.base64.encode(new Uint8Array([255, 254])), "//4=");
	eq(c.base64url.encode(new Uint8Array([255, 254])), "__4");
	eq(Array.from(c.base64.decode("//4")), [255, 254], "padding is optional");
	eq(Array.from(c.base64url.decode("__4=")), [255, 254]);
	for (const bad of ["zz", "abc"]) throws(() => c.hex.decode(bad), "not valid hex");
	for (const bad of ["_-8=", "a", "aa\nbb"]) throws(() => c.base64.decode(bad), "not valid base64", bad);

	eq([c.timingSafeEqual("a", "a"), c.timingSafeEqual("a", "b"), c.timingSafeEqual("a", "aa"), c.timingSafeEqual("a", new Uint8Array([97]))], [true, false, false, true]);
	return { externalId: "x" };`, nil)
}

func TestKeyDerivation(t *testing.T) {
	runJS(t, `
	const c = ctx.crypto;
	// RFC 6070 and RFC 7914
	eq(c.pbkdf2("password", "salt", { hash: "sha1", iterations: 4096, keyLength: 20 }), "4b007901b765489abead49d926f721d065a429c1");
	eq(c.pbkdf2("passwd", "salt", { iterations: 1, keyLength: 64 }), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
	eq(c.scrypt("password", "NaCl", { N: 1024, r: 8, p: 16, keyLength: 64 }).slice(0, 32), "fdbabe1c9d3472007856e7190d01e9fe");
	eq(c.scrypt("a", "b", { N: 16, encoding: "bytes" }).length, 32);
	throws(() => c.pbkdf2("a", "b"), "iterations is required");
	throws(() => c.pbkdf2("a", "b", { iterations: 1, digest: "sha1" }), 'unknown option "digest"');
	return { externalId: "x" };`, nil)
	// Our own PBKDF2 loop against the standard library's.
	for name, h := range hashes {
		for _, n := range []int{1, 20, 64, 100, 512} {
			got, err := pbkdf2Key(context.Background(), h, []byte("pässword"), []byte("salt"), 77, n)
			want, _ := pbkdf2.Key(h, "pässword", []byte("salt"), 77, n)
			if err != nil || hex.EncodeToString(got) != hex.EncodeToString(want) {
				t.Errorf("%s/%d: %x, want %x (%v)", name, n, got, want, err)
			}
		}
	}
}

// The recipes in docs/adapters.md, checked against hashes made by Django
// 5.2.19, Werkzeug 3.1.9 and, for ASP.NET Identity, its documented layout.
func TestPasswordFormats(t *testing.T) {
	runJS(t, docSnippet(t, "django")+docSnippet(t, "werkzeug")+docSnippet(t, "aspnet")+`
	eq(djangoHash(ctx, "lètmein", "seasalt"), "pbkdf2_sha256$1000000$seasalt$r1uLUxoxpP2Ued/qxvmje7UH9PUJBkRrvf9gGPL7Cps=");
	eq(werkzeugHash(ctx, "correct horse battery staple", "saltsaltsaltsalt"), "scrypt:32768:8:1$saltsaltsaltsalt$7ede0ebbc31a04a60f8f3771dee2d2cabdafb25ca5656edd8029f2e6dc4815a269470eda8286b62c60ee0ae000554488943fabd5e73cafbebe90fce6bdec6702");
	eq(aspnetHash(ctx, "my password", new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])), "AQAAAAIAAYagAAAAEAABAgMEBQYHCAkKCwwNDg/Q8A0WMKbtHQJQ2DHCdoEeeFBrgNlldq6vH4qX/CGqGQ==");
	eq([djangoHash(ctx, "x").split("$").length, werkzeugHash(ctx, "x").split("$").length, aspnetHash(ctx, "x").length], [4, 3, 84], "with a salt of their own");
	return { externalId: "x" };`, func(inv *Invocation) { inv.Timeout = time.Minute }) // real costs, on a slow machine
}

// Parameters a script or a row in the app's database chooses must not be able
// to keep the host busy past the deadline or take its memory.
func TestCryptoCostsAreBounded(t *testing.T) {
	runJS(t, `
	const c = ctx.crypto;
	throws(() => c.bcryptHash("x", 16), "cost must be between 4 and 15");
	throws(() => c.bcryptHash("x", 4.5), "cost must be an integer");
	throws(() => c.bcryptHash("x".repeat(73), 4), "longer than 72 bytes");
	throws(() => c.bcryptVerify("x", "$2b$31$" + "a".repeat(53)), "bcrypt cost 31; the limit is 15");
	eq(c.bcryptVerify("x", "not a hash"), false);
	throws(() => c.argon2idHash("x", { memory: 1 << 20 }), "memory must be between");
	throws(() => c.argon2idHash("x", { time: 1000 }), "time must be between");
	throws(() => c.argon2idHash("x", { memory: 8, threads: 4 }), "8 KiB per thread");
	throws(() => c.argon2idVerify("x", "$argon2id$v=19$m=1048576,t=64,p=1$c2FsdHNhbHQ$aGFzaGhhc2g"), "the limits are m=262144");
	eq(c.argon2idVerify("x", "$argon2id$v=19$m=0,t=0,p=0$c2FsdHNhbHQ$aGFzaGhhc2g"), false);
	throws(() => c.scrypt("x", "y", { N: 1 << 20, r: 8 }), "the limit is 128 MiB");
	throws(() => c.scrypt("x", "y", { N: 1 << 17, r: 8, p: 64 }), "too expensive");
	throws(() => c.scrypt("x", "y", { N: 1000 }), "power of two");
	throws(() => c.pbkdf2("x", "y", { iterations: 1e9 }), "iterations must be between");
	throws(() => c.pbkdf2("x", "y", { iterations: 1, keyLength: 1e6 }), "keyLength must be between");
	throws(() => c.randomBytes(1e6), "n must be between 1 and 1024");
	return { externalId: "x" };`, nil)

	for name, call := range map[string]string{
		"pbkdf2 is interrupted":  `ctx.crypto.pbkdf2("x", "y", { iterations: 10_000_000, hash: "sha512", keyLength: 512 })`,
		"bcrypt is not started":  `ctx.crypto.bcryptHash("x", 15)`,
		"argon2 is not started":  `ctx.crypto.argon2idHash("x", { memory: 262144, time: 16, threads: 1 })`,
		"scrypt is not started":  `ctx.crypto.scrypt("x", "y", { N: 131072, p: 4 })`,
		"verify is not started":  `ctx.crypto.bcryptVerify("x", "$2b$15$" + "a".repeat(53))`,
		"loop of small hashes":   `(() => { for (;;) ctx.crypto.bcryptHash("x", 4); })()`,
		"loop catching refusals": `(() => { for (;;) try { ctx.crypto.bcryptHash("x", 15); } catch {} })()`,
	} {
		t.Run(name, func(t *testing.T) {
			// Calibration runs once per process, not per hook.
			bcryptUnit()
			argon2Unit()
			scryptUnit()
			start := time.Now()
			out := exec(t, newRT(), HookRegister, `export function register(ctx) { `+call+`; }`, func(inv *Invocation) { inv.Timeout = 300 * time.Millisecond })
			if out.Err == nil {
				t.Fatal("no error")
			}
			if out.Err.Kind != KindTimeout && !strings.Contains(out.Err.Message, "lower the cost or raise the service's timeout") {
				t.Errorf("error = %v", out.Err)
			}
			if d := time.Since(start); d > 1500*time.Millisecond {
				t.Errorf("held the slot for %s", d)
			}
		})
	}
}

func TestGeneratedSecretsStayOutOfLogs(t *testing.T) {
	out := runJS(t, `
	const c = ctx.crypto, log = ctx.log.info;
	const pw = c.randomPassword(), raw = c.randomBytes(16);
	const derived = c.pbkdf2(pw, "salt", { iterations: 1, encoding: "base64" });
	const secrets = {
		pw, derived,
		hexOfRaw: c.hex.encode(raw), b64OfRaw: c.base64.encode(raw), btoaOfRaw: btoa(String.fromCharCode(...raw)),
		encodedPw: c.base64.encode("user:" + pw),
		digest: c.sha256(pw), sig: c.hmac("sha512", ctx.keys.k, "data", "base64url"),
		scrypt: c.scrypt(pw, "salt", { N: 16 }), bcrypt: c.bcryptHash(pw, 4),
	};
	for (const [name, value] of Object.entries(secrets)) log(name + " is <" + value + ">");
	log(raw, { raw });
	log("public", c.sha256("public"));
	return { externalId: "x" };`, func(inv *Invocation) { inv.Keys = map[string][]byte{"k": []byte("material")} })
	if len(out.Logs) != 12 {
		t.Fatalf("logs = %+v", out.Logs)
	}
	for _, l := range out.Logs[:10] {
		// Padding may stay: it says nothing.
		if msg := strings.ReplaceAll(l.Msg, "=", ""); !strings.HasSuffix(msg, "is <[redacted]>") {
			t.Errorf("leaked: %s", l.Msg)
		}
	}
	if got := out.Logs[10].Msg; got != `[16 bytes] {"raw":"[16 bytes]"}` {
		t.Errorf("bytes in a log: %s", got)
	}
	if got := out.Logs[11].Msg; strings.Contains(got, "redacted") {
		t.Errorf("a hash of public data was redacted: %s", got)
	}

	// Errors, their causes and the quoted source line are scrubbed too.
	res := exec(t, newRT(), HookRegister, `export function register(ctx) {
		const pw = ctx.crypto.randomPassword();
		throw new Error("failed for " + pw, { cause: new Error("because " + pw) });
	}`, nil)
	if res.Err == nil || res.Err.Message != "failed for [redacted]" || res.Err.Cause == nil || res.Err.Cause.Message != "because [redacted]" {
		b, _ := json.Marshal(res.Err)
		t.Errorf("error = %s", b)
	}

	// Remembering them must not eat the host's memory.
	res = exec(t, newRT(), HookRegister, `export function register(ctx) { for (;;) ctx.crypto.randomHex(1024); }`, nil)
	if res.Err == nil || !strings.Contains(res.Err.Message, "too many secrets") {
		t.Errorf("endless secrets: %v", res.Err)
	}
}
