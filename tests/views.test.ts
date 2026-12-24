/**
 * Tests for sync views (views.ts): the 0.3.0 per-file filters (`*local*`
 * rule, settings ignored keys, auth api_key-only), canonicalization, and the
 * merge helpers (keepFilteredParts / deepMerge). Pure unit tests, no fs.
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
	SETTINGS_IGNORED_KEYS,
	canonicalize,
	computeView,
	deepMerge,
	isApiKeyEntry,
	isLocalName,
	keepFilteredParts,
} from "../extensions/sync-mini/views.ts";

// ── predicates ───────────────────────────────────────────────────────────

test("isLocalName: case-insensitive substring, lookalikes safe", () => {
	assert.ok(isLocalName("ollama-local"));
	assert.ok(isLocalName("llama-swappy-local"));
	assert.ok(isLocalName("LOCAL"));
	assert.ok(isLocalName("localThing"));
	assert.ok(!isLocalName("ollama"));
	assert.ok(!isLocalName("monkey"));
	// documented over-match of the dumb rule: "locale" contains "local" —
	// a provider named e.g. "locale-data" would be excluded (accepted cost)
	assert.ok(isLocalName("locale-data"));
});

test("isApiKeyEntry: only type === api_key", () => {
	assert.ok(isApiKeyEntry({ type: "api_key", key: "sk-x" }));
	assert.ok(!isApiKeyEntry({ type: "oauth", access: "a", refresh: "r", expires: 1 }));
	assert.ok(!isApiKeyEntry({ key: "sk-x" })); // no type → conservative exclude
	assert.ok(!isApiKeyEntry("api_key"));
	assert.ok(!isApiKeyEntry(null));
});

// ── settings.json view ───────────────────────────────────────────────────

test("settings view: ignored keys stripped, user prefs + packages kept", () => {
	const raw = JSON.stringify({
		lastChangelogVersion: "1.11.0",
		extensionChangelogVersions: { "npm:pi-vcc": "1.0.3" },
		defaultTools: ["-bash", "+powershell"],
		defaultProvider: "llama-swappy-local",
		defaultModel: "qwen4-35b-a3b", // machine-local (provider pair)
		defaultThinkingLevel: "medium", // machine-local
		radiusIntroShown: true,
		packages: ["npm:pi-questions", "git:x/y"],
		httpIdleTimeoutMs: 1200000, // synced (user prefs like this stay synced)
		markdown: { codeBlockIndent: "" },
	});
	const { content, filtered } = computeView("settings.json", raw);
	const view = JSON.parse(content);
	assert.deepEqual(Object.keys(view).sort(), ["httpIdleTimeoutMs", "markdown", "packages"]);
	assert.deepEqual(filtered.sort(), [...SETTINGS_IGNORED_KEYS].sort());
});

test("settings view: ignored keys are TOP-LEVEL only", () => {
	const raw = JSON.stringify({
		defaultProvider: "local", // stripped
		nested: { defaultProvider: "keep-me", lastChangelogVersion: "keep-too" },
	});
	const { content, filtered } = computeView("settings.json", raw);
	const view = JSON.parse(content);
	assert.equal(view.defaultProvider, undefined);
	assert.deepEqual(view.nested, { defaultProvider: "keep-me", lastChangelogVersion: "keep-too" });
	assert.deepEqual(filtered, ["defaultProvider"]);
});

// ── *local* rule ─────────────────────────────────────────────────────────

test("models view: *local* provider entries stripped, dotted paths reported", () => {
	const raw = JSON.stringify({
		providers: {
			"ollama-local": { baseUrl: "http://127.0.0.1:11434/v1", models: [{ id: "m1" }] },
			neuralwatt: { baseUrl: "https://api.example.com/v1" },
		},
		modelOverrides: { "ollama-local/m1": { contextWindow: 8192 } },
	});
	const { content, filtered } = computeView("models.json", raw);
	const view = JSON.parse(content);
	assert.deepEqual(Object.keys(view.providers), ["neuralwatt"]);
	assert.equal(view.modelOverrides, undefined); // *local* at any depth
	assert.deepEqual(filtered.sort(), ["modelOverrides.ollama-local/m1", "providers.ollama-local"]);
});

test("*local* applies to EVERY batch file, any depth, case-insensitive", () => {
	// keybindings.json
	const kb = computeView("keybindings.json", JSON.stringify({ "app.localToggle": "ctrl+x", save: "ctrl+s" }));
	assert.deepEqual(Object.keys(JSON.parse(kb.content)), ["save"]);
	assert.deepEqual(kb.filtered, ["app.localToggle"]);
	// auth.json: a provider named *local* never syncs even as api_key
	const auth = computeView("auth.json", JSON.stringify({ "work-local": { type: "api_key", key: "k" } }));
	assert.equal(auth.content.trim(), "{}");
	assert.deepEqual(auth.filtered, ["work-local"]);
	// deep nesting in settings.json
	const deep = computeView("settings.json", JSON.stringify({ a: { b: { "inner-local": 1, keep: 2 } } }));
	assert.deepEqual(JSON.parse(deep.content), { a: { b: { keep: 2 } } });
	assert.deepEqual(deep.filtered, ["a.b.inner-local"]);
});

// ── auth.json view ───────────────────────────────────────────────────────

test("auth view: api_key entries sync, OAuth + unknown types excluded", () => {
	const raw = JSON.stringify({
		neuralwatt: { type: "api_key", key: "sk-secret" },
		"llama-swappy": { type: "api_key", key: "ooZ", env: { LLAMA_SWAPPY_ENDPOINT: "https://ls.example/v1" } },
		radius: { type: "oauth", access: "tok-a", refresh: "tok-r", expires: 123 },
		mystery: { type: "future-auth", token: "x" },
		untitled: { key: "no-type" },
	});
	const { content, filtered } = computeView("auth.json", raw);
	const view = JSON.parse(content);
	assert.deepEqual(Object.keys(view).sort(), ["llama-swappy", "neuralwatt"]);
	// env block travels with the entry
	assert.equal(view["llama-swappy"].env.LLAMA_SWAPPY_ENDPOINT, "https://ls.example/v1");
	// OAuth tokens never appear anywhere in the view
	assert.ok(!content.includes("tok-a"));
	assert.ok(!content.includes("tok-r"));
	assert.deepEqual(filtered.sort(), ["mystery", "radius", "untitled"]);
});

// ── canonicalization ─────────────────────────────────────────────────────

test("canonicalize: recursive key sort, arrays keep order, trailing newline", () => {
	const a = { b: { d: 1, c: 2 }, a: [3, 1, 2] };
	const b = { a: [3, 1, 2], b: { c: 2, d: 1 } };
	assert.equal(canonicalize(a), canonicalize(b)); // reorder-insensitive
	const s = canonicalize({ z: 1, a: { y: 2, b: 3 } });
	assert.ok(s.endsWith("\n"));
	assert.ok(s.indexOf('"a"') < s.indexOf('"z"')); // sorted at every level
	assert.ok(s.indexOf('"b"') < s.indexOf('"y"'));
});

test("view is reorder-insensitive end-to-end (hash-stable)", () => {
	const order1 = JSON.stringify({ packages: ["x"], outputPad: 0, lastChangelogVersion: "1" });
	const order2 = JSON.stringify({ lastChangelogVersion: "1", outputPad: 0, packages: ["x"] });
	const v1 = computeView("settings.json", order1);
	const v2 = computeView("settings.json", order2);
	assert.equal(v1.content, v2.content);
});

test("computeView: invalid JSON throws with path context", () => {
	assert.throws(() => computeView("settings.json", "{nope"), /settings\.json: invalid JSON/);
	assert.throws(() => computeView("auth.json", "not json"), /auth\.json: invalid JSON/);
});

test("computeView: view of a view is stable (idempotent, nothing left to filter)", () => {
	const once = computeView("settings.json", JSON.stringify({ defaultProvider: "x", packages: ["a"] }));
	const twice = computeView("settings.json", once.content);
	assert.equal(twice.content, once.content);
	assert.deepEqual(twice.filtered, []);
});

// ── merge helpers ────────────────────────────────────────────────────────

test("keepFilteredParts: keeps ONLY the filtered material, at depth", () => {
	const local = JSON.parse(
		JSON.stringify({
			lastChangelogVersion: "1.11.0", // ignored → keep
			packages: ["x"], // synced → drop
			defaultProvider: "local-p", // ignored → keep
			providers: {
				"ollama-local": { baseUrl: "http://127.0.0.1:1/v1" }, // *local* → keep
				neuralwatt: { baseUrl: "https://x/v1" }, // synced → drop
			},
		}),
	);
	const kept = keepFilteredParts("models.json", local) as Record<string, unknown>;
	assert.deepEqual(kept, { providers: { "ollama-local": { baseUrl: "http://127.0.0.1:1/v1" } } });

	const keptSettings = keepFilteredParts("settings.json", local) as Record<string, unknown>;
	assert.deepEqual(keptSettings, {
		lastChangelogVersion: "1.11.0",
		defaultProvider: "local-p",
		providers: { "ollama-local": { baseUrl: "http://127.0.0.1:1/v1" } }, // *local* at depth
	});
});

test("keepFilteredParts: undefined when nothing is preservable", () => {
	assert.equal(keepFilteredParts("settings.json", { packages: ["x"] }), undefined);
	assert.equal(keepFilteredParts("keybindings.json", { save: "ctrl+s" }), undefined);
	// auth: OAuth entries ARE preservable
	const kept = keepFilteredParts("auth.json", { radius: { type: "oauth", access: "a" } });
	assert.deepEqual(kept, { radius: { type: "oauth", access: "a" } });
});

test("deepMerge: base (remote) wins on conflict; extra fills missing; objects recurse", () => {
	const merged = deepMerge(
		{ a: 1, b: { x: 1, y: 2 }, keep: "base" },
		{ b: { y: 99, z: 3 }, fill: "extra", keep: "extra" },
	);
	assert.deepEqual(merged, {
		a: 1,
		b: { x: 1, y: 2, z: 3 }, // nested: base wins on y, extra fills z
		keep: "base", // non-object conflict → base wins
		fill: "extra",
	});
});