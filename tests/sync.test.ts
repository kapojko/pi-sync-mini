/**
 * Tests for sync orchestration (sync.ts): push preparation, payload
 * application with hash verification, path safety, atomic writes, backups
 * and pruning. No network. Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyPayload, preparePush } from "../extensions/sync-mini/sync.ts";
import {
	batchHash,
	collectBatch,
	parseMetadata,
	parsePayload,
	serializePayload,
	sha256Hex,
} from "../extensions/sync-mini/batch.ts";
import { decryptBlob } from "../extensions/sync-mini/crypto.ts";

const PW = "test-password-123";

async function makeAgentDir(files: Record<string, string>): Promise<string> {
	const dir = await mkdtemp(join(tmpdir(), "pisync-sync-"));
	for (const [name, content] of Object.entries(files)) {
		await writeFile(join(dir, name), content, "utf8");
	}
	return dir;
}

function prefixed(meta: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(meta)) out["x-amz-meta-" + k] = v;
	return out;
}

test("preparePush: blob + metadata consistent with the batch", async () => {
	const dir = await makeAgentDir({
		"settings.json": '{\r\n  "a": 1\r\n}\r\n',
		"proxy-mini.json": '{"httpProxy":null}\n',
	});
	try {
		const prep = await preparePush({
			agentDir: dir,
			password: PW,
			machine: "testbox",
			piver: "1.11.0",
			syncv: "0.1.0",
		});
		assert.equal(prep.fileCount, 2);

		const files = await collectBatch(dir);
		assert.equal(prep.batchHash, batchHash(files));

		// blob decrypts to a payload matching the (normalized) batch
		const payload = parsePayload(await decryptBlob(prep.blob, PW));
		assert.deepEqual(
			Object.keys(payload.files).sort(),
			["proxy-mini.json", "settings.json"],
		);
		assert.equal(payload.files["settings.json"], '{\n  "a": 1\n}\n');

		// metadata round-trips and carries the hash
		const meta = parseMetadata(prefixed(prep.metadata));
		assert.ok(meta);
		assert.equal(meta.hash, prep.batchHash);
		assert.equal(meta.filecount, "2");
		assert.equal(meta.machine, "testbox");
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("applyPayload: writes payload, backs up replaced files, keeps local-only files", async () => {
	const src = await makeAgentDir({
		"settings.json": '{"new":true}\n',
		"proxy-mini.json": '{"p":1}\n',
	});
	const tgt = await makeAgentDir({
		"settings.json": '{"old":true}\n',
		"local-only.json": '{"keep":true}\n',
	});
	try {
		const prep = await preparePush({
			agentDir: src,
			password: PW,
			machine: "m",
			piver: "1",
			syncv: "0",
		});
		const payloadJson = serializePayload(await collectBatch(src));
		const result = await applyPayload({
			agentDir: tgt,
			payloadJson,
			expectedHash: prep.batchHash,
		});

		assert.deepEqual(result.written, ["proxy-mini.json", "settings.json"]);
		assert.equal(await readFile(join(tgt, "settings.json"), "utf8"), '{"new":true}\n');
		assert.equal(await readFile(join(tgt, "proxy-mini.json"), "utf8"), '{"p":1}\n');
		// overwrite-only (decision, review #5): local-only.json untouched
		assert.equal(await readFile(join(tgt, "local-only.json"), "utf8"), '{"keep":true}\n');
		// backup holds the OLD settings.json
		assert.ok(result.backupDir);
		assert.equal(
			await readFile(join(result.backupDir as string, "settings.json"), "utf8"),
			'{"old":true}\n',
		);
		// atomic writes leave no temp files
		const leftovers = (await readdir(tgt)).filter((n) => n.endsWith(".pisync-tmp"));
		assert.deepEqual(leftovers, []);
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: hash mismatch → throws, nothing written (review #3)", async () => {
	const src = await makeAgentDir({ "settings.json": '{"new":true}\n' });
	const tgt = await makeAgentDir({ "settings.json": '{"old":true}\n' });
	try {
		const prep = await preparePush({ agentDir: src, password: PW, machine: "m", piver: "1", syncv: "0" });
		const payloadJson = serializePayload(await collectBatch(src));

		await assert.rejects(
			() =>
				applyPayload({
					agentDir: tgt,
					payloadJson,
					expectedHash: "f".repeat(64),
				}),
			/hash mismatch/,
		);
		// target untouched
		assert.equal(await readFile(join(tgt, "settings.json"), "utf8"), '{"old":true}\n');
		assert.equal(prep.batchHash.length, 64); // sanity: real hash is 64 hex
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: hostile payload paths rejected before any write (review #6)", async () => {
	const tgt = await makeAgentDir({ "settings.json": "{}\n" });
	try {
		// traversal via ".." segment
		await assert.rejects(
			() =>
				applyPayload({
					agentDir: tgt,
					payloadJson: JSON.stringify({ v: 1, files: { "settings.json": "{}", "../evil.json": "x" } }),
					expectedHash: "a".repeat(64),
				}),
			/not allowed|escape|backslash/,
		);
		// own config file can never be overwritten via sync
		await assert.rejects(
			() =>
				applyPayload({
					agentDir: tgt,
					payloadJson: JSON.stringify({ v: 1, files: { "pi-sync-mini.json": "{}" } }),
					expectedHash: "a".repeat(64),
				}),
			/excluded/,
		);
		// nothing was created
		const entries = (await readdir(tgt)).sort();
		assert.deepEqual(entries, ["settings.json"]);
	} finally {
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: CRLF payload content normalized on write, hash still matches", async () => {
	const tgt = await makeAgentDir({});
	try {
		const content = '{\r\n  "x": 1\r\n}\r\n';
		const normalized = '{\n  "x": 1\n}\n';
		const expected = batchHash([
			{
				path: "settings.json",
				content: normalized,
				sha256: sha256Hex(normalized),
				size: Buffer.byteLength(normalized),
			},
		]);
		const payloadJson = JSON.stringify({ v: 1, files: { "settings.json": content } });

		const result = await applyPayload({
			agentDir: tgt,
			payloadJson,
			expectedHash: expected,
			backup: false,
		});
		assert.equal(result.backupDir, null);
		assert.equal(await readFile(join(tgt, "settings.json"), "utf8"), normalized);
	} finally {
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: backup pruning keeps last 5 (review #6)", async () => {
	const src = await makeAgentDir({ "settings.json": '{"new":true}\n' });
	const tgt = await makeAgentDir({ "settings.json": '{"old":true}\n' });
	try {
		// seven pre-existing backup dirs (older than the new stamp)
		const backupRoot = join(tgt, ".sync-mini-backup");
		for (let i = 1; i <= 7; i++) {
			const name = `2020-01-0${i}T00-00-00-000Z`;
			await mkdir(join(backupRoot, name), { recursive: true });
			await writeFile(join(backupRoot, name, "marker.txt"), String(i), "utf8");
		}

		const prep = await preparePush({ agentDir: src, password: PW, machine: "m", piver: "1", syncv: "0" });
		const payloadJson = serializePayload(await collectBatch(src));
		const result = await applyPayload({ agentDir: tgt, payloadJson, expectedHash: prep.batchHash });
		assert.ok(result.backupDir);

		const remaining = (await readdir(backupRoot)).sort();
		assert.equal(remaining.length, 5); // pruned 7 + 1 → 5
		assert.ok(remaining.includes(result.backupDir.split(/[\\/]/).pop() as string));
		assert.ok(!remaining.includes("2020-01-01T00-00-00-000Z")); // oldest pruned
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});