/**
 * Tests for batch collection, normalization, hashing, payload
 * (de)serialization, path validation, and S3 metadata (batch.ts).
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	batchHash,
	buildMetadata,
	collectBatch,
	normalizeText,
	parseMetadata,
	parsePayload,
	sanitizeMachine,
	serializePayload,
	sha256Hex,
	validatePayloadPaths,
	type BatchFile,
} from "../extensions/sync-mini/batch.ts";

async function tempAgentDir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "pisync-batch-"));
}

test("normalizeText: CRLF → LF, lone CR untouched", () => {
	assert.equal(normalizeText("a\r\nb\r\n"), "a\nb\n");
	assert.equal(normalizeText("a\rb"), "a\rb");
	assert.equal(normalizeText("no line breaks"), "no line breaks");
});

test("collectBatch: fixed items + wildcard minus exclusions, sorted, normalized", async () => {
	const dir = await tempAgentDir();
	try {
		await writeFile(join(dir, "settings.json"), '{\r\n  "a": 1\r\n}\r\n');
		await writeFile(join(dir, "proxy-mini.json"), '{"httpProxy":null}\n');
		// Excluded / non-matching files:
		await writeFile(join(dir, "crashes.json"), "{}\n");
		await writeFile(join(dir, "models-store.json"), "{}\n");
		await writeFile(join(dir, "mcp.json"), "{}\n");
		await writeFile(join(dir, "pi-sync-mini.json"), "{}\n");
		await writeFile(join(dir, "notes.txt"), "ignored\n");
		await mkdir(join(dir, "sub"));
		await writeFile(join(dir, "sub", "inner.json"), "{}\n");

		const files = await collectBatch(dir);
		assert.deepEqual(
			files.map((f) => f.path),
			["proxy-mini.json", "settings.json"],
		);

		const settings = files.find((f) => f.path === "settings.json");
		assert.ok(settings);
		assert.equal(settings.content, '{\n  "a": 1\n}\n'); // CRLF normalized
		assert.equal(settings.size, Buffer.byteLength(settings.content)); // normalized size (review #15)
		assert.match(settings.sha256, /^[0-9a-f]{64}$/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("collectBatch: missing settings.json throws; missing optional files skipped", async () => {
	const dir = await tempAgentDir();
	try {
		await assert.rejects(
			() => collectBatch(dir),
			/required batch file missing: settings\.json/,
		);
		await writeFile(join(dir, "settings.json"), "{}\n");
		const files = await collectBatch(dir); // models/auth/keybindings absent
		assert.deepEqual(
			files.map((f) => f.path),
			["settings.json"],
		);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("collectBatch: CRLF and LF copies produce the same batch hash (Win/Linux parity)", async () => {
	const lf = await tempAgentDir();
	const crlf = await tempAgentDir();
	try {
		const body = '{"defaultProvider":"x","packages":["a"]}\n';
		await writeFile(join(lf, "settings.json"), body);
		await writeFile(join(lf, "proxy-mini.json"), '{"noProxy":"ru"}\n');
		await writeFile(join(crlf, "settings.json"), body.replaceAll("\n", "\r\n"));
		await writeFile(join(crlf, "proxy-mini.json"), '{"noProxy":"ru"}\r\n');

		const [a, b] = await Promise.all([collectBatch(lf), collectBatch(crlf)]);
		assert.equal(batchHash(a), batchHash(b));
	} finally {
		await rm(lf, { recursive: true, force: true });
		await rm(crlf, { recursive: true, force: true });
	}
});

test("batchHash: order-independent and content-sensitive", () => {
	const mk = (path: string, content: string): BatchFile => ({
		path,
		content,
		sha256: sha256Hex(content),
		size: Buffer.byteLength(content),
	});
	const a = [mk("auth.json", "{}"), mk("settings.json", '{"x":1}')];
	const b = [mk("settings.json", '{"x":1}'), mk("auth.json", "{}")];
	assert.equal(batchHash(a), batchHash(b)); // order-independent
	const c = [mk("auth.json", '{"changed":true}'), mk("settings.json", '{"x":1}')];
	assert.notEqual(batchHash(a), batchHash(c)); // content-sensitive
	assert.match(batchHash(a), /^[0-9a-f]{64}$/);
});

test("payload: serialize → parse roundtrip", () => {
	const files: BatchFile[] = [
		{ path: "settings.json", content: '{"a":1}\n', sha256: "x", size: 8 },
		{ path: "auth.json", content: '{"llama-swappy":{}}\n', sha256: "y", size: 21 },
	];
	const parsed = parsePayload(serializePayload(files));
	assert.equal(parsed.v, 1);
	assert.deepEqual(parsed.files, {
		"settings.json": '{"a":1}\n',
		"auth.json": '{"llama-swappy":{}}\n',
	});
});

test("payload: parse rejects malformed shapes (review #13)", () => {
	assert.throws(() => parsePayload("[]"), /not an object/);
	assert.throws(() => parsePayload('{"v":2,"files":{}}'), /unsupported version 2/);
	assert.throws(() => parsePayload('{"v":1,"files":[]}'), /files map missing/);
	assert.throws(() => parsePayload('{"v":1,"files":{"a.json":5}}'), /non-string content/);
});

test("validatePayloadPaths: allowlist accepts only root-level non-excluded *.json (review #6)", () => {
	assert.doesNotThrow(() =>
		validatePayloadPaths({
			"settings.json": "",
			"auth.json": "",
			"models.json": "",
			"keybindings.json": "",
			"proxy-mini.json": "",
		}),
	);
	const bad: Array<[string, RegExp]> = [
		["", /empty path/],
		["..", /escape path/],
		["C:\\evil.json", /backslash|drive letter/],
		["C:evil.json", /drive letter/],
		["/abs.json", /absolute|not allowed/],
		["./rel.json", /not allowed/],
		["sub/inner.json", /not allowed/],
		["notes.txt", /non-json/],
		["pi-sync-mini.json", /excluded/],
		["models-store.json", /excluded/],
		["mcp.json", /excluded/],
	];
	for (const [p, re] of bad) {
		assert.throws(() => validatePayloadPaths({ [p]: "" }), re, `expected reject: ${JSON.stringify(p)}`);
	}
});

test("sanitizeMachine: ASCII passthrough; non-ASCII base64 with flag", () => {
	assert.deepEqual(sanitizeMachine(" windows-main "), { value: "windows-main", encoded: false });
	const cyr = sanitizeMachine("юзер-машин");
	assert.equal(cyr.encoded, true);
	assert.equal(Buffer.from(cyr.value, "base64").toString("utf8"), "юзер-машин");
});

test("metadata: build → parse roundtrip (ASCII + non-ASCII machine)", () => {
	const hash = "a".repeat(64);
	const meta = buildMetadata({
		hash,
		machine: "юзер-pc",
		piver: "1.11.0",
		syncv: "0.1.0",
		filecount: 7,
		created: "2026-12-24T00:00:00.000Z",
	});
	// Simulate an HTTP response: lowercase header names with the meta prefix.
	const headers: Record<string, string> = {};
	for (const [k, v] of Object.entries(meta)) headers["x-amz-meta-" + k] = v;
	headers["content-type"] = "application/octet-stream";

	const parsed = parseMetadata(headers);
	assert.ok(parsed);
	assert.equal(parsed.hash, hash);
	assert.equal(parsed.machine, "юзер-pc"); // decoded from base64
	assert.equal(parsed.filecount, "7");
	assert.equal(parsed.piver, "1.11.0");
	assert.equal(parsed.created, "2026-12-24T00:00:00.000Z");
});

test("metadata: parse returns null when hash absent or malformed", () => {
	assert.equal(parseMetadata({}), null);
	assert.equal(parseMetadata({ "x-amz-meta-hash": "nothex" }), null);
	assert.equal(parseMetadata({ "x-amz-meta-created": "2026-01-01" }), null);
});