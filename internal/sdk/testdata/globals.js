// The globals of the sandbox. Compiled with and without the "dom" library.
console.log(btoa("x"), atob("eA=="), structuredClone({ a: 1 }).a.toFixed(), performance.now().toFixed());
new TextDecoder("utf-8", { fatal: true }).decode(new TextEncoder().encode("x")).toUpperCase();
for (const [name, value] of new URLSearchParams({ a: "1" })) console.warn(name.length, value.length);
const error = new UserError("no", { cause: new Error("why") });
error.message.length;
export {};
