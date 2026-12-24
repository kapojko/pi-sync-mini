/**
 * E2E tests for the 0.3.0 sync data path — HERMETIC: fake S3 server + two
 * temp agent dirs ("machine A" pushes its snapshot; "machine B" is the local
 * side). The real bucket and the real agent dir are NEVER touched, so the
 * remote/local state is exactly what the test constructs.
 *
 * Covers: the cmdDiff flow (HEAD → hash compare → GET → decrypt → verify →
 * diffBatches → renderDiff) with view-level assertions (volatile keys,
 * OAuth, and *local* entries never reach the rendering), the wrong-password
 * and hash-equal branches, and the pull-merge path end-to-end.
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	batchHash,
	collectBatch,
	normalizeText,
	parsePayload,
	sha256Hex,
	type BatchFile,
} from "../extensions/sync-mini/batch.ts";
import { DecryptError, decryptBlob } from "../extensions/sync-mini/crypto.ts";
import { diffBatches, renderDiff } from "../extensions/sync-mini/diff.ts";
import { applyPayload, preparePush } from "../extensions/sync-mini/sync.ts";
import {
	SNAPSHOT_KEY,
	getObject,
	headObject,
	putObject,
	type S3Settings,
} from "../extensions/sync-mini/s3.ts";
import { withServer } from "./fake-s3.ts";

const REMOTE_PW = "other-pc-password";

/** Machine A — the "other PC" whose snapshot the remote holds. */
async function makeMachineA(): Promise<string> {
	const dir = await tempDir();
	await writeFile(
		join(dir, "settings.json"),
		JSON.stringify({
			packages: ["git:github.com/x/y"],
			defaultModel: "model-a", // machine-local now → hidden
			hideThinkingBlock: true, // synced pref → visible
			outputPad: 11, // synced pref → visible
			lastChangelogVersion: "1.11.0",
		}) + "\n",
		"utf8",
	);
	await writeFile(
		join(dir, "auth.json"),
		JSON.stringify({
			neuralwatt: { type: "api_key", key: "sk-a-secret" },
			radius: { type: "oauth", access: "tok-a-secret", refresh: "ref-a", expires: 1 },
		}) + "\n",
		"utf8",
	);
	await writeFile(
		join(dir, "models.json"),
		JSON.stringify({
			providers: {
				shared: { baseUrl: "https://remote.example/v1" },
				"ollama-local": { baseUrl: "http://127.0.0.1:11434/v1" },
			},
		}) + "\n",
		"utf8",
	);
	await writeFile(join(dir, "keybindings.json"), JSON.stringify({ save: "ctrl+s" }) + "\n", "utf8");
	return dir;
}

/** Machine B — THIS pc: diverged local batch (rotated key, local-only entry,
 * local OAuth, different models, local *local* port, no keybindings). */
async function makeMachineB(): Promise<string> {
	const dir = await tempDir();
	await writeFile(
		join(dir, "settings.json"),
		JSON.stringify({
			packages: ["git:github.com/x/y"],
			defaultModel: "model-b", // machine-local now → hidden
			hideThinkingBlock: false,
			outputPad: 22,
			lastChangelogVersion: "0.9.0",
			defaultProvider: "my-local-provider",
		}) + "\n",
		"utf8",
	);
	await writeFile(
		join(dir, "auth.json"),
		JSON.stringify({
			neuralwatt: { type: "api_key", key: "sk-b-rotated" },
			localP: { type: "api_key", key: "sk-b-local-only" },
			radius: { type: "oauth", access: "tok-b-local", refresh: "ref-b", expires: 2 },
		}) + "\n",
		"utf8",
	);
	await writeFile(
		join(dir, "models.json"),
		JSON.stringify({
			providers: {
				shared: { baseUrl: "https://old.example/v1" },
				"ollama-local": { baseUrl: "http://127.0.0.1:9999/v1" },
			},
		}) + "\n",
		"utf8",
	);
	return dir;
}

/** The exact cmdDiff steps after a successful HEAD (meta exists, hashes differ). */
async function cmdDiffFlow(
	settings: S3Settings,
	localDir: string,
	password: string,
): Promise<{ localHash: string; metaHash: string; rendered: string }> {
	const files = await collectBatch(localDir);
	const localHash = batchHash(files);

	const { meta } = await headObject(settings, SNAPSHOT_KEY);
	if (!meta) throw new Error("no remote snapshot");
	if (meta.hash === localHash) throw new Error("hashes equal — short-circuit path");

	const get = await getObject(settings, SNAPSHOT_KEY);
	if (!get.body) throw new Error("remote snapshot body missing");
	const plaintext = await decryptBlob(get.body, password);
	const payload = parsePayload(plaintext);

	// normalize + verify against metadata hash — same safety net as cmdDiff
	const remoteFiles: Record<string, string> = {};
	const verify: BatchFile[] = [];
	for (const [p, content] of Object.entries(payload.files)) {
		const normalized = normalizeText(content);
		remoteFiles[p] = normalized;
		verify.push({
			path: p,
			content: normalized,
			sha256: sha256Hex(normalized),
			size: Buffer.byteLength(normalized, "utf8"),
		});
	}
	const recomputed = batchHash(verify);
	if (recomputed !== meta.hash.toLowerCase()) throw new Error("payload hash mismatch");

	const diff = diffBatches(files, remoteFiles, payload.filtered);
	return {
		localHash,
		metaHash: meta.hash,
		rendered: renderDiff(diff).join("\n"),
	};
}

async function tempDir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "pisync-e2e-"));
}

test("e2e diff: diverged snapshot → views-only rendering, secrets/OAuth/local hidden", async () => {
	const dirA = await makeMachineA();
	const dirB = await makeMachineB();
	try {
		await withServer(async (settings) => {
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.3.0",
			});
			await putObject(settings, prep.blob, { metadata: prep.metadata });

			const res = await cmdDiffFlow(settings, dirB, REMOTE_PW);
			assert.notEqual(res.localHash, res.metaHash);
			const r = res.rendered;

			// classification: settings/auth/models modified, keybindings remote-only
			assert.ok(r.includes("identical: 0 · modified: 3 · local-only: 0 · remote-only: 1"));
			assert.ok(r.includes("remote-only (not local): keybindings.json"));

			// api keys from BOTH sides never leak; structure stays visible
			assert.ok(!r.includes("sk-a-secret"));
			assert.ok(!r.includes("sk-b-rotated"));
			assert.ok(!r.includes("sk-b-local-only"));
			assert.match(r, /\[redacted len=\d+ sha=[0-9a-f]{8}\]/);
			assert.ok(r.includes("localP")); // local-only provider structure visible

			// volatile settings values never rendered; keys named in annotations
			assert.ok(!r.includes("0.9.0"));
			assert.ok(!r.includes("1.11.0"));
			assert.ok(r.includes("hidden by sync rules"));
			assert.ok(r.includes("lastChangelogVersion"));

			// machine-local model prefs never rendered (provider-pair rule)
			assert.ok(!r.includes("model-a"));
			assert.ok(!r.includes("model-b"));
			assert.ok(r.includes("defaultModel")); // named in the hidden annotation

			// synced prefs visible on both sides
			assert.ok(r.includes("hideThinkingBlock"));
			assert.ok(r.includes("outputPad"));

			// OAuth tokens never rendered; provider named in annotations only
			assert.ok(!r.includes("tok-a-secret"));
			assert.ok(!r.includes("tok-b-local"));
			assert.ok(!r.includes("ref-a"));
			assert.ok(!r.includes("ref-b"));

			// *local* entry values (baseUrls) never rendered
			assert.ok(!r.includes("11434"));
			assert.ok(!r.includes("9999"));
			assert.ok(r.includes("providers.ollama-local"));

		});
	} finally {
		await rm(dirA, { recursive: true, force: true });
		await rm(dirB, { recursive: true, force: true });
	}
});

test("e2e pull: merge into machine B preserves local-only material end-to-end", async () => {
	const dirA = await makeMachineA();
	const dirB = await makeMachineB();
	try {
		await withServer(async (settings) => {
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.3.0",
			});
			await putObject(settings, prep.blob, { metadata: prep.metadata });

			// full pull path: HEAD → GET → decrypt → verify → applyPayload (merge)
			const { meta } = await headObject(settings, SNAPSHOT_KEY);
			assert.ok(meta);
			const get = await getObject(settings, SNAPSHOT_KEY);
			const body = get.body;
			if (!body) throw new Error("no body");
			const plaintext = await decryptBlob(body, REMOTE_PW);
			const result = await applyPayload({
				agentDir: dirB,
				payloadJson: plaintext,
				expectedHash: meta.hash,
			});
			assert.deepEqual(result.warnings, []);
			assert.deepEqual(result.written.sort(), [
				"auth.json",
				"keybindings.json",
				"models.json",
				"settings.json",
			]);

			// settings: remote synced prefs applied, local machine-local material preserved
			const mergedSettings = JSON.parse(await readFile(join(dirB, "settings.json"), "utf8"));
			assert.equal(mergedSettings.hideThinkingBlock, true); // synced: remote wins
			assert.equal(mergedSettings.outputPad, 11); // synced: remote wins
			assert.deepEqual(mergedSettings.packages, ["git:github.com/x/y"]);
			assert.equal(mergedSettings.defaultModel, "model-b"); // ignored → local preserved
			assert.equal(mergedSettings.lastChangelogVersion, "0.9.0"); // ignored → local preserved
			assert.equal(mergedSettings.defaultProvider, "my-local-provider"); // ignored → local preserved

			// auth: remote api key won, local-only + OAuth preserved
			const auth = JSON.parse(await readFile(join(dirB, "auth.json"), "utf8"));
			assert.equal(auth.neuralwatt.key, "sk-a-secret");
			assert.equal(auth.localP.key, "sk-b-local-only");
			assert.deepEqual(auth.radius, { type: "oauth", access: "tok-b-local", refresh: "ref-b", expires: 2 });

			// models: shared provider updated, local *local* port preserved
			const models = JSON.parse(await readFile(join(dirB, "models.json"), "utf8"));
			assert.deepEqual(models.providers.shared, { baseUrl: "https://remote.example/v1" });
			assert.deepEqual(models.providers["ollama-local"], { baseUrl: "http://127.0.0.1:9999/v1" });

			// keybindings: created from remote (B had none)
			const kb = JSON.parse(await readFile(join(dirB, "keybindings.json"), "utf8"));
			assert.deepEqual(kb, { save: "ctrl+s" });
		});
	} finally {
		await rm(dirA, { recursive: true, force: true });
		await rm(dirB, { recursive: true, force: true });
	}
});

test("e2e diff: wrong password → DecryptError before any diff output", async () => {
	const dirA = await makeMachineA();
	try {
		await withServer(async (settings) => {
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.3.0",
			});
			await putObject(settings, prep.blob, { metadata: prep.metadata });

			const get = await getObject(settings, SNAPSHOT_KEY);
			const body = get.body;
			if (!body) throw new Error("no body");
			await assert.rejects(() => decryptBlob(body, "wrong-password"), DecryptError);
		});
	} finally {
		await rm(dirA, { recursive: true, force: true });
	}
});

test("e2e diff: identical snapshots → hash short-circuit, no decrypt needed", async () => {
	const dirA = await makeMachineA();
	try {
		await withServer(async (settings) => {
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.3.0",
			});
			await putObject(settings, prep.blob, { metadata: prep.metadata });

			// same content re-collected → hash equality → cmdDiff short-circuits
			const files = await collectBatch(dirA);
			const { meta } = await headObject(settings, SNAPSHOT_KEY);
			assert.ok(meta);
			assert.equal(meta.hash, batchHash(files)); // equal → "identical", no GET/decrypt
		});
	} finally {
		await rm(dirA, { recursive: true, force: true });
	}
});