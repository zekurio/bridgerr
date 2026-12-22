package sandbox

import (
	"testing"
)

func TestTextEncoding(t *testing.T) {
	runJS(t, `
	const enc = new TextEncoder(), dec = new TextDecoder();
	const bytes = (...b) => new Uint8Array(b);
	eq(Array.from(enc.encode("aé€😀")), [97, 195, 169, 226, 130, 172, 240, 159, 152, 128]);
	eq(dec.decode(enc.encode("aé€😀\u0000z")), "aé€😀\u0000z");
	eq(Array.from(enc.encode("\ud800x")), [239, 191, 189, 120], "lone surrogate");
	eq(enc.encode().length, 0);
	eq(dec.decode(), "");
	// One replacement character per maximal invalid sequence, as browsers do.
	eq(dec.decode(bytes(0x61, 0xff, 0x62)), "a\ufffdb");
	eq(dec.decode(bytes(0xe2, 0x82)), "\ufffd", "truncated");
	eq(dec.decode(bytes(0xc0, 0xaf)), "\ufffd\ufffd", "overlong");
	eq(dec.decode(bytes(0xed, 0xa0, 0x80)), "\ufffd\ufffd\ufffd", "surrogate");
	eq(dec.decode(bytes(0xf0, 0x9f, 0x98, 0x41)), "\ufffdA");
	eq(dec.decode(bytes(0xef, 0xbb, 0xbf, 0x61)), "a", "byte order mark");
	eq(new TextDecoder("UTF-8", { ignoreBOM: true }).decode(bytes(0xef, 0xbb, 0xbf, 0x61)), "\ufeffa");
	throws(() => new TextDecoder("utf-8", { fatal: true }).decode(bytes(0xff)), "UTF-8");
	throws(() => new TextDecoder("latin1"), "latin1");
	eq(dec.decode(enc.encode("héllo").buffer), "héllo", "ArrayBuffer");
	eq(dec.decode(enc.encode("xhéllo").subarray(1)), "héllo", "view with an offset");
	const long = "é".repeat(50000);
	eq(dec.decode(enc.encode(long)) === long, true, "long text");
	return { externalId: "x" };`, nil)
}

func TestBase64Globals(t *testing.T) {
	runJS(t, `
	eq(btoa("Hello, World!"), "SGVsbG8sIFdvcmxkIQ==");
	eq(atob("SGVsbG8sIFdvcmxkIQ=="), "Hello, World!");
	eq(atob(" SGk "), "Hi", "unpadded, with spaces");
	eq(btoa("\u00ff\u0000"), "/wA=");
	eq([btoa(""), atob("")], ["", ""]);
	throws(() => btoa("€"), "btoa()");
	for (const bad of ["a", "ab=c", "a*bc", "abcde", "====", "ab==="]) throws(() => atob(bad), "not valid base64", bad);
	return { externalId: "x" };`, nil)
}

func TestURLSearchParams(t *testing.T) {
	runJS(t, `
	const p = new URLSearchParams("?a=1&b=x+y%26&a=2&empty&%zz=%e9");
	eq([...p], [["a", "1"], ["b", "x y&"], ["a", "2"], ["empty", ""], ["%zz", "\ufffd"]]);
	eq([p.get("a"), p.getAll("a"), p.get("none"), p.has("b")], ["1", ["1", "2"], null, true]);
	p.set("a", "9"); p.append("c", "é ~*-._"); p.delete("b"); p.delete("%zz");
	eq(String(p), "a=9&empty=&c=%C3%A9+%7E*-._");
	eq(new URLSearchParams({ q: "a b", n: 1 }).toString(), "q=a+b&n=1");
	eq(new URLSearchParams([["x", "1"], ["x", "2"]]).toString(), "x=1&x=2");
	eq(new URLSearchParams(p).toString(), p.toString());
	p.sort(); eq([...p.keys()], ["a", "c", "empty"]);
	const seen = []; p.forEach((v, k) => seen.push(k + v)); eq(seen.length, 3);
	return { externalId: "x" };`, nil)
}

func TestStructuredClone(t *testing.T) {
	runJS(t, `
	const src = { d: new Date(5), m: new Map([["a", { b: 1 }]]), s: new Set([1]), u: new Uint8Array([1, 2]), n: null, big: 1n, list: [1, , 3] };
	src.self = src;
	const c = structuredClone(src);
	eq([c !== src, c.self === c, c.d instanceof Date && +c.d, c.m.get("a").b, c.s.has(1), Array.from(c.u), c.big === 1n, 1 in c.list], [true, true, 5, 1, true, [1, 2], true, false]);
	c.m.get("a").b = 2; c.u[0] = 9;
	eq([src.m.get("a").b, src.u[0]], [1, 1], "independent");
	const frozen = structuredClone(ctx.user); frozen.groups.push("x"); eq(frozen.groups, ["users", "x"], "a frozen ctx value can be cloned and changed");
	const e = structuredClone(new TypeError("no", { cause: 1 })); eq([e instanceof TypeError, e.message], [true, "no"]);
	throws(() => structuredClone(() => 1), "function");
	throws(() => structuredClone({ a: Symbol("x") }), "ymbol");
	const proto = structuredClone(JSON.parse('{"__proto__": {"admin": true}}'));
	eq([proto.admin, Object.hasOwn(proto, "__proto__")], [undefined, true], "__proto__ stays data");
	return { externalId: "x" };`, nil)
}

func TestTimeInAHook(t *testing.T) {
	runJS(t, `
	throws(() => setTimeout(() => {}, 1), "setTimeout() is not available: a hook runs to completion");
	throws(() => setInterval(() => {}, 1), "setInterval() is not available");
	eq([typeof clearTimeout(1), typeof clearInterval(undefined)], ["undefined", "undefined"]);
	const a = performance.now(); let x = 0; while (performance.now() === a && x < 1e6) x++;
	eq([typeof a, performance.now() >= a, Object.keys(performance)], ["number", true, ["now"]]);
	eq(Math.abs(Date.now() - new Date().getTime()) < 1000, true);
	for (const gone of ["std", "os", "bjson", "print", "scriptArgs", "gc", "navigator", "__bridgerr_host", "__bridgerr_sdk", "fetch", "require", "process"]) eq(typeof globalThis[gone], "undefined", gone);
	return { externalId: "x" };`, nil)
}

func TestSDKClasses(t *testing.T) {
	runJS(t, `
	eq(globalThis.UserError === UserError, true);
	const cause = new Error("why");
	const u = new UserError("no", { cause });
	eq([u instanceof Error, u.name, u.message, u.cause === cause, Object.keys(u)], [true, "UserError", "no", true, []]);
	class Taken extends UserError {}
	eq(new Taken("x") instanceof UserError, true);
	const def = {}; eq(defineAdapter(def) === def, true);
	return { externalId: "x" };`, nil)
}
