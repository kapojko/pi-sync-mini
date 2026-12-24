/**
 * Real-remote diff probe (manual tool, NOT part of the extension).
 *
 * Runs the exact /sync diff data path against the configured provider and
 * the REAL agent dir — STRICTLY READ-ONLY, nothing is written anywhere, no
 * prompts (the saved password is used once; /sync diff would prompt ≤3 times
 * instead). The remote/local state is unpredictable by design, so EVERY
 * branch is handled explicitly:
 *
 *   not configured        → message, exit 2
 *   no saved password     → message, exit 2 (cmdDiff would prompt)
 *   no remote snapshot    → message, exit 2
 *   hashes equal          → "identical" (short-circuit), exit 0
 *   wrong password        → DecryptError message, exit 2 (cmdDiff would prompt)
 *   payload hash mismatch → abort message, exit 1
 *   diverged              → HEAD/GET/decrypt/verify → diffBatches → renderDiff
 *
 * Prints NO secrets: keys/passwords are never printed; file contents appear
 * only via the shared maskSecrets fingerprints (same rendering as /sync diff).
 *
 * Usage: node probe-diff.ts
 */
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
	defaultConfigPath,
	isConfigured,
	loadSyncConfig,
	s3Settings,
} from "./extensions/sync-mini/config.ts";
import { DecryptError, decryptBlob } from "./extensions/sync-mini/crypto.ts";
import { diffBatches, renderDiff } from "./extensions/sync-mini/diff.ts";
import { SNAPSHOT_KEY, getObject, headObject } from "./extensions/sync-mini/s3.ts";

const agentDir = getAgentDir();
console.log(`agent dir : ${agentDir}`);

const cfg = await loadSyncConfig(defaultConfigPath());
if (!cfg || !isConfigured(cfg)) {
	console.log("NOT CONFIGURED — run /sync auth first (probe aborts, exit 2)");
	process.exit(2);
}
const s = s3Settings(cfg);
console.log(`target    : ${s.endpoint} / ${s.bucket} / ${s.prefix}/${SNAPSHOT_KEY} (region ${s.region})`);

// 1. Local batch (cmdDiff step 1)
const files = await collectBatch(agentDir);
const localHash = batchHash(files);
console.log(`local     : ${files.length} files · hash ${localHash.slice(0, 16)}…`);

// 2. HEAD (cmdDiff step 2)
const { meta } = await headObject(s, SNAPSHOT_KEY);
if (!meta) {
	console.log("NO REMOTE SNAPSHOT — nothing to diff (use /sync out to create one)");
	process.exit(2);
}
console.log(
	`remote    : pushed ${meta.created || "?"} from ${meta.machine || "?"} · ${meta.filecount} files · hash ${meta.hash.slice(0, 16)}… (piver ${meta.piver || "?"}, syncv ${meta.syncv || "?"})`,
);

// 3. Hash-equal short-circuit (cmdDiff step 3) — no GET, no password
if (meta.hash === localHash) {
	console.log("identical — hashes match, no differences (no password needed)");
	process.exit(0);
}

// 4. GET + decrypt (cmdDiff step 4; probe uses the saved password once —
//    the real command retries with prompts, which a probe cannot do)
if (!cfg.passwordObf) {
	console.log("NO SAVED PASSWORD — /sync diff would prompt interactively (probe aborts, exit 2)");
	process.exit(2);
}
const get = await getObject(s, SNAPSHOT_KEY);
if (!get.body) throw new Error("GET returned no body");
let plaintext: string;
try {
	plaintext = await decryptBlob(get.body, deobfuscatePassword(cfg.passwordObf));
} catch (err) {
	if (err instanceof DecryptError) {
		console.log(
			"DECRYPT FAILED — remote snapshot was encrypted with a DIFFERENT password " +
				"(likely the other PC's). /sync diff would prompt for it (≤3 attempts).",
		);
		process.exit(2);
	}
	throw err;
}

// 5. Payload-hash verify (cmdDiff step 5 — same safety net as /sync in).
//    A pre-0.3.0 (v1) snapshot is rejected here with the scope message —
//    report it gracefully instead of crashing the probe.
let payload;
try {
	payload = parsePayload(plaintext);
} catch (err) {
	console.log(`INCOMPATIBLE SNAPSHOT — ${(err as Error).message}`);
	process.exit(2);
}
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
if (recomputed !== meta.hash.toLowerCase()) {
	console.error(
		`PAYLOAD HASH MISMATCH — expected ${meta.hash.slice(0, 16)}…, got ${recomputed.slice(0, 16)}… ` +
			`(remote changed mid-probe or blob is wrong); no diff shown`,
	);
	process.exit(1);
}
console.log(`decrypt   : ok (${Object.keys(payload.files).length} files), payload hash verified`);

// 6. Diff + render — the EXACT rendering /sync diff shows
const diff = diffBatches(files, remoteFiles, payload.filtered);
console.log("");
console.log(renderDiff(diff).join("\n"));
console.log("");
console.log("PROBE OK — diff computed (read-only; nothing written)");
process.exit(0);