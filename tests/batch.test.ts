/**
 * Tests for batch collection (0.3.0 curated scope), hashing, payload
 * (de)serialization, path validation, and S3 metadata (batch.ts).
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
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

test("collectBatch: curated 4-file batch only — unrelated root json ignored", async () => {
	const dir = await tempAgentDir();
	try {
		await writeFile(join(dir, "settings.json"), '{"packages":["x"]}\n');
		await writeFile(join(dir, "keybindings.json"), '{"save":"ctrl+s"}\n');
		await writeFile(join(dir, "models.json"), '{"providers":{}}\n');
		// machine-state / extension / pi-managed files must NOT enter the batch
		await writeFile(join(dir, "trust.json"), '{"D:\\\\Jira":true}\n');
		await writeFile(join(dir, "web-mini.json"), '{"exaApiKey":"x"}\n');
		await writeFile(join(dir, "crashes.json"), "{}\n");
		await writeFile(join(dir, "proxy-mini.json"), "{}\n");
		await writeFile(join(dir, "pi-sync-mini.json"), "{}\n");

		const files = await collectBatch(dir);
		// auth.json absent → skipped (optional); sorted by path
		assert.deepEqual(files.map((f) => f.path), [
			"keybindings.json",
			"models.json",
			"settings.json",
		]);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("collectBatch: settings stored as sync view, filtered reported", async () => {
	const dir = await tempAgentDir();
	try {
		await writeFile(
			join(dir, "settings.json"),
			JSON.stringify({
				lastChangelogVersion: "1.11.0",
				defaultProvider: "llama-swappy-local",
				packages: ["npm:pi-questions"],
				defaultModel: "qwen4-35b-a3b",
			}),
		);
		const files = await collectBatch(dir);
		const settings = files.find((f) => f.path === "settings.json");
		assert.ok(settings);
		const view = JSON.parse(settings.content);
		assert.deepEqual(Object.keys(view).sort(), ["packages"]);
		assert.ok(!settings.content.includes("lastChangelogVersion"));
		assert.ok(!settings.content.includes("llama-swappy-local"));
		assert.ok(!settings.content.includes("defaultModel")); // machine-local now
		assert.deepEqual([...(settings.filtered ?? [])].sort(), [
			"defaultModel",
			"defaultProvider",
			"lastChangelogVersion",
		]);
		assert.equal(settings.sha256, sha256Hex(settings.content));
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

test("collectBatch: broken optional file aborts; broken settings throws unreadable", async () => {
	const dir = await tempAgentDir();
	try {
		await writeFile(join(dir, "settings.json"), '{"packages":["x"]}\n');
		await writeFile(join(dir, "auth.json"), "{broken json");
		await assert.rejects(
			() => collectBatch(dir),
			/optional batch file unreadable: auth\.json/,
		);

		await writeFile(join(dir, "auth.json"), "{}\n");
		await writeFile(join(dir, "settings.json"), "{broken json");
		await assert.rejects(
			() => collectBatch(dir),
			/required batch file unreadable: settings\.json/,
		);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("collectBatch: CRLF and LF copies produce the same batch hash (Win/Linux parity)", async () => {
	const lf = await tempAgentDir();
	const crlf = await tempAgentDir();
	try {
		const body = '{"defaultProvider":"x","packages":["a"],"lastChangelogVersion":"1"}\n';
		await writeFile(join(lf, "settings.json"), body);
		await writeFile(join(lf, "models.json"), '{"providers":{"neuralwatt":{}}}\n');
		await writeFile(join(crlf, "settings.json"), body.replaceAll("\n", "\r\n"));
		await writeFile(join(crlf, "models.json"), '{"providers":{"neuralwatt":{}}}\r\n');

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

test("payload: serialize → parse roundtrip (authenticated v3, filtered map)", () => {
	const files: BatchFile[] = [
		{
			path: "settings.json",
			content: '{\n  "packages": []\n}\n',
			sha256: "x",
			size: 20,
			filtered: ["lastChangelogVersion"],
		},
		{ path: "auth.json", content: "{}\n", sha256: "y", size: 3 },
	];
	const parsed = parsePayload(serializePayload(files));
	assert.equal(parsed.v, 3);
	assert.equal(parsed.hash, batchHash(files));
	assert.deepEqual(parsed.files, {
		"settings.json": '{\n  "packages": []\n}\n',
		"auth.json": "{}\n",
	});
	assert.deepEqual(parsed.filtered, { "settings.json": ["lastChangelogVersion"] });
});

test("payload: legacy v1 rejected with actionable scope message", () => {
	assert.throws(
		() => parsePayload(JSON.stringify({ v: 1, files: { "settings.json": "{}" } })),
		/legacy v1.*\/sync out/,
	);
});

test("payload: parse rejects malformed shapes (review #13)", () => {
	const hash = "a".repeat(64);
	assert.throws(() => parsePayload("[]"), /not an object/);
	assert.throws(() => parsePayload('{"v":4,"files":{}}'), /unsupported version 4/);
	assert.throws(() => parsePayload('{"v":3,"files":{}}'), /authenticated hash missing/);
	assert.throws(() => parsePayload(JSON.stringify({ v: 3, hash, files: [] })), /files map missing/);
	assert.throws(
		() => parsePayload(JSON.stringify({ v: 3, hash, files: { "settings.json": 5 } })),
		/non-string content/,
	);
	assert.throws(
		() => parsePayload(JSON.stringify({ v: 3, hash, files: {}, filtered: [] })),
		/filtered map malformed/,
	);
	assert.throws(
		() => parsePayload(JSON.stringify({ v: 3, hash, files: {}, filtered: { "settings.json": [5] } })),
		/filtered entry for unknown file/,
	);
});

test("validatePayloadPaths: membership in the curated batch is the whole check", () => {
	assert.doesNotThrow(() =>
		validatePayloadPaths({
			"settings.json": "",
			"auth.json": "",
			"models.json": "",
			"keybindings.json": "",
		}),
	);
	const bad = [
		"",
		"proxy-mini.json", // extension config — never synced in 0.3.0
		"trust.json",
		"pi-sync-mini.json",
		"../evil.json",
		"sub/inner.json",
		"C:\\evil.json",
		"/abs.json",
		"./rel.json",
		"notes.txt",
	];
	for (const p of bad) {
		assert.throws(
			() => validatePayloadPaths({ "settings.json": "", [p]: "" }),
			/not in sync batch/,
			`expected reject: ${JSON.stringify(p)}`,
		);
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
		syncv: "0.3.0",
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