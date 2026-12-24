/**
 * Tests for the diff module (diff.ts): batch classification, secret masking
 * (auth.json / web-mini.json shapes), line diff, truncation, formatting-only
 * detection. No network. Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
	DIFF_LINE_CAP,
	diffBatches,
	isSecretKey,
	keyWords,
	lineDiff,
	maskSecrets,
	renderDiff,
} from "../extensions/sync-mini/diff.ts";
import { sha256Hex, type BatchFile } from "../extensions/sync-mini/batch.ts";

/** BatchFile from already-normalized content. */
function bf(path: string, content: string): BatchFile {
	return {
		path,
		content,
		sha256: sha256Hex(content),
		size: Buffer.byteLength(content, "utf8"),
	};
}

const FINGERPRINT = /^\[redacted len=\d+ sha=[0-9a-f]{8}\]$/;

// ── isSecretKey / keyWords ───────────────────────────────────────────────

test("keyWords: camelCase / snake_case / kebab-case splitting", () => {
	assert.deepEqual(keyWords("exaApiKey"), ["exa", "api", "key"]);
	assert.deepEqual(keyWords("api_key"), ["api", "key"]);
	assert.deepEqual(keyWords("refreshToken"), ["refresh", "token"]);
	assert.deepEqual(keyWords("access"), ["access"]);
});

test("isSecretKey: secret words match on boundaries, lookalikes do not", () => {
	// pi auth.json shapes
	assert.ok(isSecretKey("key"));
	// extension configs (real web-mini.json field)
	assert.ok(isSecretKey("exaApiKey"));
	assert.ok(isSecretKey("apiKey"));
	assert.ok(isSecretKey("client_secret"));
	// pi OAuth credential fields (pi-ai OAuthCredentials: access/refresh/expires)
	assert.ok(isSecretKey("access"));
	assert.ok(isSecretKey("refresh"));
	assert.ok(isSecretKey("refreshToken"));
	// lookalikes must NOT match (no over-masking of ordinary words)
	assert.ok(!isSecretKey("monkey"));
	assert.ok(!isSecretKey("keyboard"));
	assert.ok(!isSecretKey("turkey"));
	assert.ok(!isSecretKey("noProxy"));
	assert.ok(!isSecretKey("fetchMode"));
	assert.ok(!isSecretKey("expires")); // numeric OAuth field — not a secret word
});

// ── maskSecrets ──────────────────────────────────────────────────────────

test("maskSecrets: auth.json shape — providers visible, keys fingerprinted", () => {
	const auth = JSON.stringify({
		neuralwatt: { type: "api_key", key: "sk-secret-neuralwatt-123" },
		minimax: { type: "api_key", key: "sk-secret-minimax-456" },
	});
	const { text, maskedCount } = maskSecrets(auth);
	assert.ok(text);
	assert.equal(maskedCount, 2);
	// structure stays visible
	assert.ok(text.includes("neuralwatt"));
	assert.ok(text.includes("minimax"));
	assert.ok(text.includes("api_key"));
	// secret values never appear; fingerprints do
	assert.ok(!text.includes("sk-secret-neuralwatt-123"));
	assert.ok(!text.includes("sk-secret-minimax-456"));
	const fps = text.match(/\[redacted len=\d+ sha=[0-9a-f]{8}\]/g);
	assert.equal(fps?.length, 2);
	for (const fp of fps ?? []) assert.match(fp, FINGERPRINT);
	// fingerprint is one-way and stable: same value → same fingerprint
	const again = maskSecrets(
		JSON.stringify({ x: { key: "sk-secret-neuralwatt-123" } }),
	);
	assert.ok(again.text?.includes(text.match(/sha=([0-9a-f]{8})/)?.[1] ?? "\u0000"));
});

test("maskSecrets: extension config with exaApiKey masked, rest untouched", () => {
	const { text, maskedCount } = maskSecrets(
		JSON.stringify({ exaApiKey: "9a2fa4ca-8225-4826-ac59-6d251e12c4f4", fetchMode: "builtin" }),
	);
	assert.ok(text);
	assert.equal(maskedCount, 1);
	assert.ok(!text.includes("9a2fa4ca"));
	assert.ok(text.includes("builtin")); // non-secret value visible
});

test("maskSecrets: nested objects and arrays are walked", () => {
	const { text, maskedCount } = maskSecrets(
		JSON.stringify({
			providers: [{ name: "p1", token: "tok-1" }, { name: "p2", token: "tok-2" }],
			plain: "visible",
		}),
	);
	assert.equal(maskedCount, 2);
	assert.ok(text);
	assert.ok(!text.includes("tok-1"));
	assert.ok(!text.includes("tok-2"));
	assert.ok(text.includes("p1"));
	assert.ok(text.includes("visible"));
});

test("maskSecrets: unparseable content → text null", () => {
	assert.deepEqual(maskSecrets("{not json"), { text: null, maskedCount: 0 });
	assert.deepEqual(maskSecrets(""), { text: null, maskedCount: 0 });
});

// ── diffBatches: classification ──────────────────────────────────────────

test("diffBatches: identical / modified / local-only / remote-only", () => {
	const local = [
		bf("settings.json", '{"a":1}\n'), // modified
		bf("models.json", '{"m":1}\n'), // identical
		bf("auth.json", '{"k":1}\n'), // local-only
	];
	const remote: Record<string, string> = {
		"settings.json": '{"a":2}\n',
		"models.json": '{"m":1}\n',
		"keybindings.json": '{"s":"ctrl+s"}\n', // remote-only
	};
	const diff = diffBatches(local, remote);
	assert.deepEqual(diff.identical, ["models.json"]);
	assert.deepEqual(
		diff.modified.map((f) => f.path),
		["settings.json"],
	);
	assert.deepEqual(diff.localOnly, ["auth.json"]);
	assert.deepEqual(diff.remoteOnly, ["keybindings.json"]);

	const mod = diff.modified[0];
	assert.ok(mod);
	assert.equal(mod.status, "modified");
	assert.equal(mod.localSha, sha256Hex('{"a":1}\n'));
	assert.equal(mod.remoteSha, sha256Hex('{"a":2}\n'));
	// masked text is canonicalized (2-space, space after colon)
	assert.ok(mod.diffLines?.some((l) => l.includes('"a": 1')));
	assert.ok(mod.diffLines?.some((l) => l.includes('"a": 2')));
});

test("diffBatches: all-identical batch → everything in identical, nothing else", () => {
	const local = [bf("settings.json", '{"a":1}\n')];
	const diff = diffBatches(local, { "settings.json": '{"a":1}\n' });
	assert.deepEqual(diff.identical, ["settings.json"]);
	assert.deepEqual(diff.modified, []);
	assert.deepEqual(diff.localOnly, []);
	assert.deepEqual(diff.remoteOnly, []);
});

// ── diffBatches: masking in the rendered diff ────────────────────────────

test("diffBatches: added provider login visible, secret values never leak", () => {
	const localAuth = JSON.stringify({
		neuralwatt: { type: "api_key", key: "sk-local-key-aaa" },
	});
	const remoteAuth = JSON.stringify({
		neuralwatt: { type: "api_key", key: "sk-local-key-aaa" },
		minimax: { type: "api_key", key: "sk-remote-key-bbb" },
	});
	const diff = diffBatches([bf("auth.json", localAuth)], { "auth.json": remoteAuth });
	const mod = diff.modified.find((f) => f.path === "auth.json");
	assert.ok(mod);
	assert.ok(mod.diffLines);
	const rendered = mod.diffLines.join("\n");
	// the added provider's structure is visible…
	assert.ok(rendered.includes("minimax"));
	// …but no key material from either side
	assert.ok(!rendered.includes("sk-local-key-aaa"));
	assert.ok(!rendered.includes("sk-remote-key-bbb"));
	// both keys shown as fingerprints
	assert.equal((rendered.match(/\[redacted len=\d+ sha=/g) ?? []).length >= 1, true);
	assert.ok(mod.maskedCount >= 1);
});

test("diffBatches: rotated key is visible via fingerprint change (structure same)", () => {
	const localAuth = JSON.stringify({ p: { type: "api_key", key: "old-key-value" } });
	const remoteAuth = JSON.stringify({ p: { type: "api_key", key: "new-key-value" } });
	const diff = diffBatches([bf("auth.json", localAuth)], { "auth.json": remoteAuth });
	const mod = diff.modified.find((f) => f.path === "auth.json");
	assert.ok(mod);
	assert.equal(mod.formattingOnly, false); // key rotation is a REAL difference
	assert.ok(mod.diffLines?.some((l) => l.startsWith("-") && l.includes("[redacted")));
	assert.ok(mod.diffLines?.some((l) => l.startsWith("+") && l.includes("[redacted")));
	// the two fingerprints must differ → rotation is visible without values
	const rendered = mod.diffLines?.join("\n") ?? "";
	const fps = rendered.match(/sha=([0-9a-f]{8})/g) ?? [];
	assert.ok(new Set(fps).size >= 2); // two distinct fingerprints → rotation visible
});

test("diffBatches: formatting-only difference → formattingOnly, empty diff", () => {
	const compact = '{"a":1,"b":[1,2]}';
	const pretty = JSON.stringify({ a: 1, b: [1, 2] }, null, 2);
	assert.notEqual(compact, pretty); // raw hashes differ
	const diff = diffBatches([bf("settings.json", compact)], { "settings.json": pretty });
	const mod = diff.modified.find((f) => f.path === "settings.json");
	assert.ok(mod);
	assert.equal(mod.formattingOnly, true);
	assert.deepEqual(mod.diffLines, []);
});

test("diffBatches: unparseable modified file → diff hidden (null), hashes still shown", () => {
	const diff = diffBatches(
		[bf("settings.json", "not json at all")],
		{ "settings.json": "{}\n" },
	);
	const mod = diff.modified.find((f) => f.path === "settings.json");
	assert.ok(mod);
	assert.equal(mod.diffLines, null);
	assert.equal(mod.formattingOnly, false);
	assert.ok(mod.localSha);
	assert.ok(mod.remoteSha);
});

test("diffBatches: CRLF remote content normalized before comparison", () => {
	const local = [bf("settings.json", '{"a":1}\n')];
	const diff = diffBatches(local, { "settings.json": '{\r\n  "a": 1\r\n}' });
	// normalized remote ≠ local raw → modified; masked texts differ (formatting)
	const mod = diff.modified.find((f) => f.path === "settings.json");
	assert.ok(mod);
	assert.equal(mod.formattingOnly, true);
});

// ── diffBatches: truncation ──────────────────────────────────────────────

test("diffBatches: huge change truncates at DIFF_LINE_CAP", () => {
	const n = DIFF_LINE_CAP + 20;
	const oldArr = Array.from({ length: n }, (_, i) => `old-${i}`);
	const newArr = Array.from({ length: n }, (_, i) => `new-${i}`);
	const diff = diffBatches(
		[bf("models.json", JSON.stringify(oldArr, null, 2))],
		{ "models.json": JSON.stringify(newArr, null, 2) },
	);
	const mod = diff.modified.find((f) => f.path === "models.json");
	assert.ok(mod);
	assert.equal(mod.truncated, true);
	assert.equal(mod.diffLines?.length, DIFF_LINE_CAP);
});

test("diffBatches: small change stays untruncated", () => {
	const diff = diffBatches(
		[bf("settings.json", '{\n  "a": 1\n}\n')],
		{ "settings.json": '{\n  "a": 2\n}\n' },
	);
	const mod = diff.modified.find((f) => f.path === "settings.json");
	assert.ok(mod);
	assert.equal(mod.truncated, false);
	assert.ok(mod.diffLines && mod.diffLines.length < DIFF_LINE_CAP);
});

// ── renderDiff ───────────────────────────────────────────────────────────

test("renderDiff: counts line, per-file entries, one-sided lists", () => {
	const diff = diffBatches(
		[
			bf("settings.json", '{\n  "a": 1\n}\n'),
			bf("auth.json", JSON.stringify({ p: { type: "api_key", key: "sk-local" } }, null, 2)),
			bf("keybindings.json", "{}\n"), // local-only
		],
		{
			"settings.json": '{\n  "a": 2\n}\n',
			"auth.json": JSON.stringify({ p: { type: "api_key", key: "sk-remote" }, q: { type: "api_key", key: "sk-other" } }, null, 2),
			"models.json": "{}\n", // remote-only
		},
	);
	const lines = renderDiff(diff);
	assert.ok(lines[0]?.includes("identical: 0 · modified: 2 · local-only: 1 · remote-only: 1"));
	// modified entries carry path + size + sha transition
	assert.ok(lines.some((l) => l.startsWith("~ settings.json (") && l.includes("sha ")));
	// secret files announce fingerprinting; values never rendered
	assert.ok(lines.some((l) => l.includes("secret values fingerprinted — values hidden")));
	const rendered = lines.join("\n");
	assert.ok(!rendered.includes("sk-local"));
	assert.ok(!rendered.includes("sk-remote"));
	assert.ok(!rendered.includes("sk-other"));
	assert.ok(rendered.includes("q")); // structure of the added provider visible
	assert.ok(lines.some((l) => l.startsWith("local-only (not on remote): keybindings.json")));
	assert.ok(lines.some((l) => l.startsWith("remote-only (not local): models.json")));
});

test("renderDiff: filtered annotations from both sides", () => {
	const localFiles = [bf("settings.json", '{\n  "packages": []\n}\n')];
	localFiles[0].filtered = ["lastChangelogVersion", "defaultProvider"];
	const diff = diffBatches(
		localFiles,
		{ "settings.json": '{\n  "packages": ["x"]\n}\n' },
		{ "settings.json": ["radiusIntroShown"] },
	);
	const mod = diff.modified[0];
	assert.ok(mod);
	assert.deepEqual(mod.filteredLocal, ["lastChangelogVersion", "defaultProvider"]);
	assert.deepEqual(mod.filteredRemote, ["radiusIntroShown"]);
	const rendered = renderDiff(diff).join("\n");
	assert.ok(rendered.includes("local hidden by sync rules: lastChangelogVersion, defaultProvider"));
	assert.ok(rendered.includes("remote hidden by sync rules: radiusIntroShown"));
});

// ── lineDiff ─────────────────────────────────────────────────────────────

test("lineDiff: identical input → empty", () => {
	assert.deepEqual(lineDiff("a\nb\nc", "a\nb\nc"), []);
	assert.deepEqual(lineDiff("", ""), []);
});

test("lineDiff: additions/removals with context and hunk markers", () => {
	const a = "l1\nl2\nl3\nl4\nl5";
	const b = "l1\nl2\nX\nl4\nl5\nextra";
	const d = lineDiff(a, b);
	assert.ok(d.includes("@@"));
	assert.ok(d.some((l) => l === "-l3"));
	assert.ok(d.some((l) => l === "+X"));
	assert.ok(d.some((l) => l === "+extra"));
	assert.ok(d.some((l) => l === " l1")); // context line, space-prefixed
});

test("lineDiff: far-apart changes form separate hunks", () => {
	const a = Array.from({ length: 20 }, (_, i) => `l${i}`).join("\n");
	const b = a.replace("l0", "L0").replace("l19", "L19");
	const d = lineDiff(a, b, 1);
	assert.equal(d.filter((l) => l === "@@").length, 2);
	assert.ok(d.some((l) => l === "-l0"));
	assert.ok(d.some((l) => l === "+L19"));
});

test("lineDiff: pure insertion at end", () => {
	const d = lineDiff("a\nb", "a\nb\nc");
	assert.deepEqual(d, ["@@", " a", " b", "+c"]);
});