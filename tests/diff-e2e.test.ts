/**
 * E2E test for the /sync diff data path — HERMETIC: fake S3 server + two
 * temp agent dirs ("machine A" pushes its snapshot; "machine B" is the local
 * side). The real bucket and the real agent dir are NEVER touched, so the
 * remote/local state is exactly what the test constructs — no dependence on
 * unpredictable production state.
 *
 * Exercises the exact cmdDiff flow: collect local batch → HEAD → hash
 * compare → GET → decrypt → payload-hash verify → diffBatches → renderDiff.
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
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
import { preparePush } from "../extensions/sync-mini/sync.ts";
import { SNAPSHOT_KEY, getObject, headObject, putObject, type S3Settings } from "../extensions/sync-mini/s3.ts";
import { withServer } from "./fake-s3.ts";

const REMOTE_PW = "other-pc-password";

/** The exact cmdDiff steps after a successful HEAD (meta exists, hashes differ). */
async function cmdDiffFlow(
	settings: S3Settings,
	localDir: string,
	password: string,
): Promise<{ localHash: string; metaHash: string; rendered: string; identical: string[] }> {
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

	const diff = diffBatches(files, remoteFiles);
	return {
		localHash,
		metaHash: meta.hash,
		rendered: renderDiff(diff).join("\n"),
		identical: diff.identical,
	};
}

async function tempDir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "pisync-e2e-"));
}

test("e2e diff: diverged snapshot from another PC → full flow, masked rendering", async () => {
	// machine A — the "other PC" whose snapshot the remote holds
	const dirA = await tempDir();
	await writeFile(
		join(dirA, "settings.json"),
		JSON.stringify({ defaultModel: "model-a", packages: ["git:x/y"] }, null, 2) + "\n",
		"utf8",
	);
	await writeFile(
		join(dirA, "auth.json"),
		JSON.stringify({ provider1: { type: "api_key", key: "sk-a-secret-key" } }, null, 2) + "\n",
		"utf8",
	);
	await writeFile(join(dirA, "shared.json"), '{"same":true}\n', "utf8");

	// machine B — THIS pc: diverged local batch (rotated key, new provider,
	// changed model, extra local-only file)
	const dirB = await tempDir();
	await writeFile(
		join(dirB, "settings.json"),
		JSON.stringify({ defaultModel: "model-b", extra: 1 }, null, 2) + "\n",
		"utf8",
	);
	await writeFile(
		join(dirB, "auth.json"),
		JSON.stringify(
			{
				provider1: { type: "api_key", key: "sk-b-rotated-key" },
				provider2: { type: "api_key", key: "sk-brand-new-key" },
			},
			null,
			2,
		) + "\n",
		"utf8",
	);
	await writeFile(join(dirB, "shared.json"), '{"same":true}\n', "utf8"); // identical on both sides
	await writeFile(join(dirB, "local-only.json"), '{"l":1}\n', "utf8");

	try {
		await withServer(async (settings) => {
			// "other PC" pushes its snapshot (the unpredictable real-bucket stand-in)
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.1.0",
			});
			await putObject(settings, prep.blob, { metadata: prep.metadata });

			const res = await cmdDiffFlow(settings, dirB, REMOTE_PW);

			assert.notEqual(res.localHash, res.metaHash); // diverged, as constructed
			assert.deepEqual(res.identical, ["shared.json"]);

			const r = res.rendered;
			// classification counts
			assert.ok(r.includes("identical: 1 · modified: 2 · local-only: 1 · remote-only: 0"));
			// secret values from BOTH sides never leak
			assert.ok(!r.includes("sk-a-secret-key"));
			assert.ok(!r.includes("sk-b-rotated-key"));
			assert.ok(!r.includes("sk-brand-new-key"));
			// structure stays visible: added provider, changed model
			assert.ok(r.includes("provider2"));
			assert.ok(r.includes("model-a"));
			assert.ok(r.includes("model-b"));
			// fingerprints present (rotation/addition visible without values)
			assert.match(r, /\[redacted len=\d+ sha=[0-9a-f]{8}\]/);
			// one-sided files listed
			assert.ok(r.includes("local-only (not on remote): local-only.json"));
		});
	} finally {
		await rm(dirA, { recursive: true, force: true });
		await rm(dirB, { recursive: true, force: true });
	}
});

test("e2e diff: wrong password → DecryptError before any diff output", async () => {
	const dirA = await tempDir();
	await writeFile(join(dirA, "settings.json"), '{"a":1}\n', "utf8");
	try {
		await withServer(async (settings) => {
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.1.0",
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
	const dirA = await tempDir();
	await writeFile(join(dirA, "settings.json"), '{"a":1}\n', "utf8");
	await writeFile(join(dirA, "auth.json"), '{"p":{"type":"api_key","key":"sk-x"}}\n', "utf8");
	try {
		await withServer(async (settings) => {
			const prep = await preparePush({
				agentDir: dirA,
				password: REMOTE_PW,
				machine: "other-pc",
				piver: "1.11.0",
				syncv: "0.1.0",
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