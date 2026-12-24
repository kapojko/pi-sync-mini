import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	batchHash,
	collectBatch,
	parsePayload,
	serializePayload,
	sha256Hex,
	verifyPayload,
	type BatchFile,
} from "../extensions/sync-mini/batch.ts";
import {
	configPrefix,
	generateConfigId,
	loadSyncConfig,
	saveSyncConfig,
	validateSyncConfig,
} from "../extensions/sync-mini/config.ts";
import { decryptBlob } from "../extensions/sync-mini/crypto.ts";
import {
	S3Error,
	getObject,
	headObject,
	isConditionalUnsupported,
	isPreconditionFailed,
	putObject,
} from "../extensions/sync-mini/s3.ts";
import { applyPayload, preparePush } from "../extensions/sync-mini/sync.ts";
import { computeView, deepMerge, keepFilteredParts } from "../extensions/sync-mini/views.ts";
import { withServer } from "./fake-s3.ts";

const PW = "regression-password-123";

function batchFile(path: string, content: string): BatchFile {
	return { path, content, sha256: sha256Hex(content), size: Buffer.byteLength(content) };
}

async function tempDir(): Promise<string> {
	return mkdtemp(join(tmpdir(), "pisync-regression-"));
}

test("views: filtered array elements never become null and local arrays survive merge", () => {
	const raw = JSON.stringify({ items: [{ fooLocal: 1 }], keep: [{ ok: true }] });
	const view = computeView("settings.json", raw);
	assert.deepEqual(JSON.parse(view.content), { keep: [{ ok: true }] });
	assert.ok(!view.content.includes("null"));
	assert.deepEqual(keepFilteredParts("settings.json", JSON.parse(raw)), {
		items: [{ fooLocal: 1 }],
	});
});

test("views: non-object roots are rejected and __proto__ is data, not a setter", () => {
	for (const raw of ["null", "[]", '"text"', "42"]) {
		assert.throws(() => computeView("settings.json", raw), /root must be a JSON object/);
	}
	const raw = '{"__proto__":{"polluted":true},"safe":1}';
	const view = computeView("settings.json", raw);
	const parsed = JSON.parse(view.content) as Record<string, unknown>;
	assert.equal(Object.prototype.hasOwnProperty.call(parsed, "__proto__"), true);
	assert.equal(({} as Record<string, unknown>).polluted, undefined);
	const merged = deepMerge(parsed, JSON.parse('{"__proto__":{"extra":true}}'));
	assert.equal(Object.prototype.hasOwnProperty.call(merged, "__proto__"), true);
	assert.equal(({} as Record<string, unknown>).extra, undefined);
});

test("payload: changing a file without updating the authenticated hash is rejected", () => {
	const files = [batchFile("settings.json", '{"packages":[]}\n')];
	const payload = JSON.parse(serializePayload(files)) as { files: Record<string, string> };
	payload.files["settings.json"] = '{"packages":["attacker"]}\n';
	assert.throws(() => verifyPayload(payload), /payload hash mismatch/);
});

test("applyPayload: malformed remote view prepares nothing and writes nothing", async () => {
	const dir = await tempDir();
	try {
		await writeFile(join(dir, "settings.json"), '{"old":true}\n');
		await writeFile(join(dir, "models.json"), '{"providers":{"keep":true}}\n');
		const files = [
			batchFile("settings.json", "{broken remote"),
			batchFile("models.json", '{"providers":{}}\n'),
		];
		await assert.rejects(
			() => applyPayload({ agentDir: dir, payloadJson: serializePayload(files) }),
			/payload view for settings\.json is not valid JSON/,
		);
		assert.equal(await readFile(join(dir, "settings.json"), "utf8"), '{"old":true}\n');
		assert.equal(await readFile(join(dir, "models.json"), "utf8"), '{"providers":{"keep":true}}\n');
		assert.deepEqual((await readdir(dir)).sort(), ["models.json", "settings.json"]);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("applyPayload: payload without required settings.json is rejected", async () => {
	const dir = await tempDir();
	try {
		await writeFile(join(dir, "settings.json"), "{}\n");
		const files = [batchFile("auth.json", "{}\n")];
		await assert.rejects(
			() => applyPayload({ agentDir: dir, payloadJson: serializePayload(files) }),
			/required settings\.json is missing/,
		);
		assert.equal(await readFile(join(dir, "settings.json"), "utf8"), "{}\n");
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("collectBatch: pull repair mode skips only malformed optional files", async () => {
	const dir = await tempDir();
	try {
		await writeFile(join(dir, "settings.json"), "{}\n");
		await writeFile(join(dir, "auth.json"), "{broken");
		await assert.rejects(() => collectBatch(dir), /optional batch file unreadable/);
		const files = await collectBatch(dir, { skipBrokenOptional: true });
		assert.deepEqual(files.map((f) => f.path), ["settings.json"]);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("preparePush: supplied batch is the exact confirmed/uploaded snapshot", async () => {
	const dir = await tempDir();
	try {
		await writeFile(join(dir, "settings.json"), '{"packages":["before"]}\n');
		const files = await collectBatch(dir);
		const prep = await preparePush({
			agentDir: dir,
			files,
			password: PW,
			machine: "test",
			piver: "test",
			syncv: "test",
		});
		await writeFile(join(dir, "settings.json"), '{"packages":["after"]}\n');
		const payload = parsePayload(await decryptBlob(prep.blob, PW));
		assert.equal(payload.files["settings.json"], files[0].content);
		assert.equal(payload.hash, batchHash(files));
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("S3 integration: encoded prefix path is signed exactly as transmitted", async () => {
	await withServer(async (settings) => {
		const special = { ...settings, prefix: "users/a b/%/$/ü" };
		const body = Buffer.from("encoded-path-body");
		await putObject(special, body);
		const head = await headObject(special);
		assert.equal(head.status, 200);
		assert.ok(head.etag);
		const get = await getObject(special);
		assert.equal(get.body?.toString("utf8"), "encoded-path-body");
	});
});

test("S3 integration: If-None-Match and If-Match prevent lost updates", async () => {
	await withServer(async (settings) => {
		await putObject(settings, Buffer.from("one"), { ifNoneMatch: "*" });
		const first = await headObject(settings);
		assert.ok(first.etag);
		await assert.rejects(
			() => putObject(settings, Buffer.from("two"), { ifNoneMatch: "*" }),
			(err: unknown) => isPreconditionFailed(err) && (err as S3Error).status === 412,
		);
		await putObject(settings, Buffer.from("two"), { ifMatch: first.etag as string });
		const second = await headObject(settings);
		assert.notEqual(second.etag, first.etag);
		await assert.rejects(
			() => putObject(settings, Buffer.from("three"), { ifMatch: first.etag as string }),
			(err: unknown) => isPreconditionFailed(err),
		);
		assert.equal((await getObject(settings)).body?.toString("utf8"), "two");
	});
});

test("S3 integration: unsupported conditional writes are distinguishable from preconditions", async () => {
	await withServer(
		async (settings) => {
			await assert.rejects(
				() => putObject(settings, Buffer.from("body"), { ifNoneMatch: "*" }),
				(err: unknown) => isConditionalUnsupported(err) && !isPreconditionFailed(err),
			);
			await putObject(settings, Buffer.from("body"));
			assert.equal((await getObject(settings)).body?.toString("utf8"), "body");
		},
		{ rejectConditional: true },
	);
});

test("config: atomic rewrite replaces broad permissions and leaves no temp file", async (t) => {
	if (process.platform === "win32") {
		t.skip("POSIX mode bits are not meaningful on Windows");
		return;
	}
	const dir = await tempDir();
	try {
		const path = join(dir, "pi-sync-mini.json");
		await writeFile(path, "old", { mode: 0o644 });
		await chmod(path, 0o644);
		const cfg = validateSyncConfig({
			endpoint: "https://s3.example.com",
			bucket: "b",
			configId: generateConfigId(),
			accessKeyId: "a",
			secretAccessKey: "s",
		});
		await saveSyncConfig(path, cfg);
		assert.equal((await stat(path)).mode & 0o777, 0o600);
		assert.equal((await loadSyncConfig(path))?.configId, cfg.configId);
		assert.equal(configPrefix(cfg.configId), `users/${cfg.configId}`);
		assert.deepEqual((await readdir(dir)).filter((n) => n.endsWith(".pisync-tmp")), []);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});
