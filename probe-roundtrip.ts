/**
 * Real-provider round-trip probe (manual tool, NOT part of the extension).
 *
 * Uses the configured Config ID and saved password, collects one batch for
 * confirmation/upload, verifies any existing remote before overwriting it,
 * and applies the result only to a temporary directory. Prints no passwords,
 * keys, or file contents.
 *
 * Usage: node probe-roundtrip.ts
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import {
	batchHash,
	collectBatch,
	parsePayload,
	verifyPayload,
} from "./extensions/sync-mini/batch.ts";
import {
	configPrefix,
	deobfuscatePassword,
	defaultConfigPath,
	isConfigured,
	loadSyncConfig,
	s3Settings,
} from "./extensions/sync-mini/config.ts";
import { decryptBlob } from "./extensions/sync-mini/crypto.ts";
import {
	getObject,
	headObject,
	isConditionalUnsupported,
	isPreconditionFailed,
	putObject,
} from "./extensions/sync-mini/s3.ts";
import { applyPayload, preparePush } from "./extensions/sync-mini/sync.ts";

const agentDir = getAgentDir();
console.log(`agent dir : ${agentDir}`);

const cfg = await loadSyncConfig(defaultConfigPath());
if (!cfg || !isConfigured(cfg)) throw new Error("pi-sync-mini is not configured");
if (!cfg.passwordObf) throw new Error("password not saved — re-run /sync auth with 'remember'");
const password = deobfuscatePassword(cfg.passwordObf); // used, never printed
const s = s3Settings(cfg);
console.log(`target    : ${s.endpoint} / ${s.bucket} / ${configPrefix(cfg.configId)}/snapshot.enc (region ${s.region})`);

// Collect once: this exact array is encrypted and compared below.
const files = await collectBatch(agentDir);
const prep = await preparePush({
	agentDir,
	files,
	password,
	machine: cfg.machine,
	piver: "probe",
	syncv: "0.4.0",
});
console.log(`batch     : ${prep.fileCount} files, hash ${prep.batchHash.slice(0, 16)}…, blob ${prep.blob.length} bytes`);

const head = await headObject(s);
const remoteExists = head.status === 200;
if (remoteExists) {
	if (!head.meta) throw new Error("remote metadata is invalid; refusing to overwrite");
	const current = await getObject(s);
	if (!current.body) throw new Error("remote changed during preflight");
	if (current.meta?.hash !== head.meta.hash) throw new Error("remote changed during preflight");
	try {
		const oldPayload = parsePayload(await decryptBlob(current.body, password));
		verifyPayload(oldPayload, head.meta.hash);
	} catch {
		throw new Error("remote exists but cannot be verified with the saved password; refusing to overwrite");
	}
}
const strongEtag = remoteExists && head.etag && !head.etag.startsWith("W/") ? head.etag : null;
if (remoteExists && !strongEtag) {
	console.log("warning   : no strong ETag; verified remote will be replaced last-write-wins");
}
try {
	await putObject(s, prep.blob, {
		metadata: prep.metadata,
		ifMatch: remoteExists ? strongEtag ?? undefined : undefined,
		ifNoneMatch: remoteExists ? undefined : "*",
	});
} catch (err) {
	if (isPreconditionFailed(err)) throw new Error("remote changed since preflight; nothing pushed");
	if (!isConditionalUnsupported(err)) throw err;
	console.log("warning   : conditional writes unsupported; retrying last-write-wins");
	await putObject(s, prep.blob, { metadata: prep.metadata });
}
console.log("PUT       : ok");

const headAfter = await headObject(s);
if (!headAfter.meta || headAfter.meta.hash !== prep.batchHash) {
	throw new Error("remote metadata does not match the uploaded batch");
}
const get = await getObject(s);
if (!get.body) throw new Error("GET returned no body");
const payloadJson = await decryptBlob(get.body, password);
const payload = parsePayload(payloadJson);
const verified = verifyPayload(payload, headAfter.meta.hash);
console.log(`decrypt   : ok (${verified.files.length} files), authenticated hash verified`);

const tmp = await mkdtemp(join(tmpdir(), "pisync-probe-"));
try {
	const res = await applyPayload({ agentDir: tmp, payloadJson, expectedHash: headAfter.meta.hash });
	console.log(`apply     : ${res.written.length} files → temp dir`);
	let diffs = 0;
	for (const f of files) {
		const written = await readFile(join(tmp, f.path), "utf8");
		const ok = written === f.content;
		if (!ok) diffs++;
		console.log(`  ${ok ? "OK  " : "DIFF"} ${f.path}`);
	}
	if (diffs !== 0) throw new Error(`ROUNDTRIP FAILED: ${diffs} file(s) differ`);
} finally {
	await rm(tmp, { recursive: true, force: true });
}
console.log("ROUNDTRIP OK");
