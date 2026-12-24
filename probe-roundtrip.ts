/**
 * Real-bucket round-trip probe (manual tool, NOT part of the extension).
 *
 * Full data path against the configured provider, using the REAL config:
 *   collect batch (sync views) → encrypt → PUT → HEAD (metadata) → GET →
 *   decrypt → verify hash → apply payload to a TEMP dir → compare views
 *   against the originals (0.3.0: views, not raw files — the temp dir
 *   starts empty, so merge = view as-is).
 *
 * The real agent dir is only READ here; the pull side applies to a temp dir
 * so live configs are never touched. Prints NO secrets (no keys, no password,
 * no file contents — only sizes, hashes, metadata).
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
	normalizeText,
	parsePayload,
	sha256Hex,
	type BatchFile,
} from "./extensions/sync-mini/batch.ts";
import {
	deobfuscatePassword,
	isConfigured,
	loadSyncConfig,
	s3Settings,
	defaultConfigPath,
} from "./extensions/sync-mini/config.ts";
import { decryptBlob } from "./extensions/sync-mini/crypto.ts";
import { getObject, headObject, putObject } from "./extensions/sync-mini/s3.ts";
import { applyPayload, preparePush } from "./extensions/sync-mini/sync.ts";

const agentDir = getAgentDir();
console.log(`agent dir : ${agentDir}`);

const cfg = await loadSyncConfig(defaultConfigPath());
if (!cfg || !isConfigured(cfg)) throw new Error("pi-sync-mini is not configured");
if (!cfg.passwordObf) throw new Error("password not saved — re-run /sync auth with 'remember'");
const password = deobfuscatePassword(cfg.passwordObf); // used, never printed
const s = s3Settings(cfg);
console.log(`target    : ${s.endpoint} / ${s.bucket} / ${s.prefix}/snapshot.enc (region ${s.region})`);

// 1. Prepare (collect + encrypt + metadata) — same code path as /sync out
const prep = await preparePush({
	agentDir,
	password,
	machine: cfg.machine,
	piver: "probe",
	syncv: "0.3.0",
});
console.log(`batch     : ${prep.fileCount} files, hash ${prep.batchHash.slice(0, 16)}…, blob ${prep.blob.length} bytes`);

// 2. PUT to the real bucket
await putObject(s, prep.blob, { metadata: prep.metadata });
console.log("PUT       : ok");

// 3. HEAD → metadata roundtrip (what /sync status uses for divergence)
const head = await headObject(s);
console.log(`HEAD      : ${head.status} meta=${JSON.stringify(head.meta)}`);
if (!head.meta) throw new Error("no metadata on remote snapshot");
if (head.meta.hash !== prep.batchHash) throw new Error("remote metadata hash ≠ local batch hash");

// 4. GET → decrypt with the SAVED (obfuscated) password → hash verify
const get = await getObject(s);
if (!get.body) throw new Error("GET returned no body");
const payloadJson = await decryptBlob(get.body, password);
const payload = parsePayload(payloadJson);

const files: BatchFile[] = Object.entries(payload.files).map(([path, content]) => {
	const normalized = normalizeText(content);
	return {
		path,
		content: normalized,
		sha256: sha256Hex(normalized),
		size: Buffer.byteLength(normalized, "utf8"),
	};
});
const recomputed = batchHash(files);
console.log(`decrypt   : ok (${Object.keys(payload.files).length} files), hash match: ${recomputed === head.meta.hash}`);
if (recomputed !== head.meta.hash) throw new Error("recomputed hash ≠ remote metadata hash");

// 5. Apply to a TEMP dir (never the live agent dir) and compare views.
//    The temp dir starts empty → merge writes the views verbatim, so each
//    written file must equal the source agent dir's sync view byte-for-byte.
const tmp = await mkdtemp(join(tmpdir(), "pisync-probe-"));
const res = await applyPayload({ agentDir: tmp, payloadJson, expectedHash: head.meta.hash });
console.log(`apply     : ${res.written.length} files → temp dir`);
const origFiles = await collectBatch(agentDir);
let diffs = 0;
for (const f of origFiles) {
	const written = await readFile(join(tmp, f.path), "utf8");
	const ok = written === f.content; // view comparison (0.3.0)
	if (!ok) diffs++;
	console.log(`  ${ok ? "OK  " : "DIFF"} ${f.path}`);
}
await rm(tmp, { recursive: true, force: true });

console.log(diffs === 0 ? "ROUNDTRIP OK" : `ROUNDTRIP FAILED: ${diffs} file(s) differ`);
process.exit(diffs === 0 ? 0 : 1);