/**
 * Tests for sync orchestration (sync.ts): push preparation (view-based) and
 * payload application with merge semantics — 0.3.0. No network. Run: npm test
 *
 * Merge rules under test: remote views win on shared keys; local parts the
 * views filter out are preserved (settings ignored keys, `*local*` entries,
 * OAuth credentials, local-only api keys); broken local settings.json aborts
 * before any write; broken optional files are replaced with a warning.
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

/** Valid authenticated v3 payload (sync views) + matching batch hash. */
async function payloadFrom(agentDir: string): Promise<{ payloadJson: string; hash: string }> {
	const files = await collectBatch(agentDir);
	return { payloadJson: serializePayload(files), hash: batchHash(files) };
}

function prefixed(meta: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(meta)) out["x-amz-meta-" + k] = v;
	return out;
}

// ── preparePush ──────────────────────────────────────────────────────────

test("preparePush: blob carries views (no volatile/OAuth/local), hash matches batch", async () => {
	const dir = await makeAgentDir({
		"settings.json": JSON.stringify({
			packages: ["npm:x"],
			lastChangelogVersion: "1.11.0",
			defaultProvider: "local",
		}),
		"auth.json": JSON.stringify({
			neuralwatt: { type: "api_key", key: "sk-x" },
			radius: { type: "oauth", access: "tok", refresh: "ref", expires: 1 },
		}),
		"models.json": JSON.stringify({
			providers: { neuralwatt: { baseUrl: "https://x/v1" }, "ollama-local": { baseUrl: "http://127.0.0.1:1/v1" } },
		}),
	});
	try {
		const prep = await preparePush({
			agentDir: dir,
			password: PW,
			machine: "testbox",
			piver: "1.11.0",
			syncv: "0.3.0",
		});
		assert.equal(prep.fileCount, 3);

		const files = await collectBatch(dir);
		assert.equal(prep.batchHash, batchHash(files));

		const payload = parsePayload(await decryptBlob(prep.blob, PW));
		assert.equal(payload.v, 3);
		const settingsView = JSON.parse(payload.files["settings.json"]);
		assert.deepEqual(Object.keys(settingsView).sort(), ["packages"]);
		const authView = JSON.parse(payload.files["auth.json"]);
		assert.deepEqual(Object.keys(authView), ["neuralwatt"]); // OAuth excluded
		const modelsView = JSON.parse(payload.files["models.json"]);
		assert.deepEqual(Object.keys(modelsView.providers), ["neuralwatt"]); // *local* excluded
		assert.deepEqual([...(payload.filtered?.["settings.json"] ?? [])].sort(), [
			"defaultProvider",
			"lastChangelogVersion",
		]);

		const meta = parseMetadata(prefixed(prep.metadata));
		assert.ok(meta);
		assert.equal(meta.hash, prep.batchHash);
		assert.equal(meta.filecount, "3");
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

// ── applyPayload: merge semantics ────────────────────────────────────────

test("applyPayload: settings — remote view wins, local ignored keys preserved", async () => {
	const src = await makeAgentDir({
		"settings.json": JSON.stringify({
			packages: ["new"],
			hideThinkingBlock: true, // synced pref → remote wins
			defaultModel: "m-new", // ignored → NOT in remote view
			lastChangelogVersion: "1",
		}),
	});
	const tgt = await makeAgentDir({
		"settings.json": JSON.stringify({
			packages: ["old"],
			hideThinkingBlock: false,
			defaultModel: "m-old", // ignored → preserved
			lastChangelogVersion: "0.9.0", // ignored → preserved
			defaultProvider: "my-local", // ignored → preserved
		}),
	});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		const result = await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash });
		assert.deepEqual(result.written, ["settings.json"]);

		const merged = JSON.parse(await readFile(join(tgt, "settings.json"), "utf8"));
		assert.deepEqual(merged.packages, ["new"]); // remote wins on shared keys
		assert.equal(merged.hideThinkingBlock, true); // synced pref: remote wins
		assert.equal(merged.defaultModel, "m-old"); // ignored → local preserved
		assert.equal(merged.lastChangelogVersion, "0.9.0"); // ignored → local preserved
		assert.equal(merged.defaultProvider, "my-local"); // ignored → local preserved
		assert.deepEqual(result.warnings, []);
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: models — remote providers win, local *local* entries preserved", async () => {
	const src = await makeAgentDir({
		"settings.json": '{"packages":["x"]}\n', // collectBatch requires it
		"models.json": JSON.stringify({
			providers: {
				shared: { baseUrl: "https://remote/v1" },
				"ollama-local": { baseUrl: "http://127.0.0.1:11434/v1" },
			},
		}),
	});
	const tgt = await makeAgentDir({
		"models.json": JSON.stringify({
			providers: {
				shared: { baseUrl: "https://old/v1" },
				"ollama-local": { baseUrl: "http://127.0.0.1:9999/v1" }, // local port differs
				"old-only": { baseUrl: "https://gone/v1" }, // not in remote → dropped
			},
		}),
	});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash });

		const merged = JSON.parse(await readFile(join(tgt, "models.json"), "utf8"));
		assert.deepEqual(merged.providers.shared, { baseUrl: "https://remote/v1" });
		assert.deepEqual(merged.providers["ollama-local"], { baseUrl: "http://127.0.0.1:9999/v1" }); // preserved verbatim
		assert.equal(merged.providers["old-only"], undefined); // remote wins the namespace
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: auth — remote api keys win, OAuth + local-only api keys preserved", async () => {
	const src = await makeAgentDir({
		"settings.json": '{"packages":["x"]}\n', // collectBatch requires it
		"auth.json": JSON.stringify({
			p1: { type: "api_key", key: "sk-remote-rotated" },
			p2: { type: "api_key", key: "sk-remote-two" },
		}),
	});
	const tgt = await makeAgentDir({
		"auth.json": JSON.stringify({
			p1: { type: "api_key", key: "sk-local-old" },
			p3: { type: "api_key", key: "sk-local-only" },
			oauthP: { type: "oauth", access: "tok-a", refresh: "tok-r", expires: 123 },
		}),
	});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash });

		const merged = JSON.parse(await readFile(join(tgt, "auth.json"), "utf8"));
		assert.equal(merged.p1.key, "sk-remote-rotated"); // remote api key wins
		assert.equal(merged.p2.key, "sk-remote-two"); // added from remote
		assert.equal(merged.p3.key, "sk-local-only"); // local-only kept (overwrite-only)
		assert.deepEqual(merged.oauthP, { type: "oauth", access: "tok-a", refresh: "tok-r", expires: 123 }); // OAuth untouched
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: keybindings — whole-file sync, *local* keys preserved", async () => {
	const src = await makeAgentDir({
		"settings.json": '{"packages":["x"]}\n', // collectBatch requires it
		"keybindings.json": JSON.stringify({ save: "ctrl+s", load: "ctrl+l" }),
	});
	const tgt = await makeAgentDir({
		"settings.json": "{}\n",
		"keybindings.json": JSON.stringify({ save: "old", "app.localToggle": "ctrl+x" }),
	});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash });

		const merged = JSON.parse(await readFile(join(tgt, "keybindings.json"), "utf8"));
		assert.deepEqual(merged, { save: "ctrl+s", load: "ctrl+l", "app.localToggle": "ctrl+x" });
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: absent local files are written as the view", async () => {
	const src = await makeAgentDir({ "settings.json": JSON.stringify({ packages: ["x"], radiusIntroShown: true }) });
	const tgt = await makeAgentDir({});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		const result = await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash, backup: false });
		assert.deepEqual(result.written, ["settings.json"]);
		assert.equal(result.backupDir, null);
		const view = JSON.parse(await readFile(join(tgt, "settings.json"), "utf8"));
		assert.deepEqual(view, { packages: ["x"] }); // radiusIntroShown filtered, nothing to preserve
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

// ── applyPayload: safety ─────────────────────────────────────────────────

test("applyPayload: broken local settings.json aborts before any write", async () => {
	const src = await makeAgentDir({
		"settings.json": '{"packages":["x"]}\n',
		"models.json": '{"providers":{}}\n',
	});
	const tgt = await makeAgentDir({
		"settings.json": "{broken",
		"models.json": '{"providers":{"keep":"me"}}\n',
	});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		await assert.rejects(
			() => applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash }),
			/local settings\.json is not valid JSON.*nothing written/s,
		);
		// pre-pass guarantee: NOTHING was touched
		assert.equal(await readFile(join(tgt, "settings.json"), "utf8"), "{broken");
		assert.equal(await readFile(join(tgt, "models.json"), "utf8"), '{"providers":{"keep":"me"}}\n');
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: broken optional local file replaced with warning", async () => {
	const src = await makeAgentDir({
		"settings.json": '{"packages":["x"]}\n',
		"auth.json": '{"p":{"type":"api_key","key":"sk-x"}}\n',
	});
	const tgt = await makeAgentDir({
		"settings.json": "{}\n",
		"auth.json": "{broken auth",
	});
	try {
		const { payloadJson, hash } = await payloadFrom(src);
		const result = await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash, backup: false });
		assert.equal(result.warnings.length, 1);
		assert.match(result.warnings[0], /auth\.json was not valid JSON — replaced/);
		const view = JSON.parse(await readFile(join(tgt, "auth.json"), "utf8"));
		assert.deepEqual(Object.keys(view), ["p"]);
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: hash mismatch → throws, nothing written (review #3)", async () => {
	const src = await makeAgentDir({ "settings.json": '{"packages":["x"]}\n' });
	const tgt = await makeAgentDir({ "settings.json": '{"old":true}\n' });
	try {
		const { payloadJson } = await payloadFrom(src);
		await assert.rejects(
			() => applyPayload({ agentDir: tgt, payloadJson, expectedHash: "f".repeat(64) }),
			/payload hash mismatch/,
		);
		assert.equal(await readFile(join(tgt, "settings.json"), "utf8"), '{"old":true}\n');
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: legacy v1 payload rejected with scope message", async () => {
	const tgt = await makeAgentDir({ "settings.json": "{}\n" });
	try {
		await assert.rejects(
			() =>
				applyPayload({
					agentDir: tgt,
					payloadJson: JSON.stringify({ v: 1, files: { "settings.json": "{}" } }),
					expectedHash: "a".repeat(64),
				}),
			/legacy v1.*\/sync out/,
		);
	} finally {
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: hostile payload paths rejected before any write", async () => {
	const tgt = await makeAgentDir({ "settings.json": "{}\n" });
	try {
		for (const p of ["proxy-mini.json", "pi-sync-mini.json", "../evil.json", "sub/inner.json"]) {
			const hostile = [
				{ path: "settings.json", content: "{}\n" },
				{ path: p, content: "x" },
			].map((f) => ({
				...f,
				sha256: sha256Hex(f.content),
				size: Buffer.byteLength(f.content),
			}));
			await assert.rejects(
				() =>
					applyPayload({
						agentDir: tgt,
						payloadJson: serializePayload(hostile),
						expectedHash: batchHash(hostile),
					}),
				/not in sync batch/,
			);
		}
		assert.deepEqual((await readdir(tgt)).sort(), ["settings.json"]);
	} finally {
		await rm(tgt, { recursive: true, force: true });
	}
});

test("applyPayload: CRLF payload content normalized on write, hash still matches", async () => {
	const tgt = await makeAgentDir({});
	try {
		const content = '{\r\n  "packages": []\r\n}\r\n';
		const normalized = '{\n  "packages": []\n}\n';
		const expected = batchHash([
			{
				path: "settings.json",
				content: normalized,
				sha256: sha256Hex(normalized),
				size: Buffer.byteLength(normalized),
			},
		]);
		const payloadJson = JSON.stringify({
			v: 3,
			hash: expected,
			files: { "settings.json": content },
		});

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

test("applyPayload: backup of replaced files, pruning keeps last 5 (review #6)", async () => {
	const src = await makeAgentDir({ "settings.json": '{"packages":["new"]}\n' });
	const tgt = await makeAgentDir({ "settings.json": '{"packages":["old"]}\n' });
	try {
		const backupRoot = join(tgt, ".sync-mini-backup");
		for (let i = 1; i <= 7; i++) {
			const name = `2020-01-0${i}T00-00-00-000Z`;
			await mkdir(join(backupRoot, name), { recursive: true });
			await writeFile(join(backupRoot, name, "marker.txt"), String(i), "utf8");
		}

		const { payloadJson, hash } = await payloadFrom(src);
		const result = await applyPayload({ agentDir: tgt, payloadJson, expectedHash: hash });
		assert.ok(result.backupDir);
		assert.equal(
			await readFile(join(result.backupDir as string, "settings.json"), "utf8"),
			'{"packages":["old"]}\n',
		);

		const remaining = (await readdir(backupRoot)).sort();
		assert.equal(remaining.length, 5); // pruned 7 + 1 → 5
		assert.ok(remaining.includes(result.backupDir.split(/[\\/]/).pop() as string));
		assert.ok(!remaining.includes("2020-01-01T00-00-00-000Z")); // oldest pruned

		// atomic writes leave no temp files
		const leftovers = (await readdir(tgt)).filter((n) => n.endsWith(".pisync-tmp"));
		assert.deepEqual(leftovers, []);
	} finally {
		await rm(src, { recursive: true, force: true });
		await rm(tgt, { recursive: true, force: true });
	}
});