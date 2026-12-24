/**
 * Real-remote diff probe (manual tool, NOT part of the extension).
 *
 * Strictly read-only: uses the saved password, always GETs/decrypts/verifies
 * the authenticated payload (even when plaintext metadata equals the local
 * hash), and renders through the same diff functions as /sync diff. Prints no
 * passwords, keys, or raw file contents.
 *
 * Usage: node probe-diff.ts
 */
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import { batchHash, collectBatch, parsePayload, verifyPayload } from "./extensions/sync-mini/batch.ts";
import {
	configPrefix,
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
console.log(`target    : ${s.endpoint} / ${s.bucket} / ${configPrefix(cfg.configId)}/${SNAPSHOT_KEY} (region ${s.region})`);

const files = await collectBatch(agentDir);
const localHash = batchHash(files);
console.log(`local     : ${files.length} files · hash ${localHash.slice(0, 16)}…`);

const head = await headObject(s, SNAPSHOT_KEY);
if (head.status === 404) {
	console.log("NO REMOTE SNAPSHOT — nothing to diff (use /sync out to create one)");
	process.exit(2);
}
if (!head.meta) throw new Error("remote snapshot exists but metadata is missing or invalid");
console.log(
	`remote    : pushed ${head.meta.created || "?"} from ${head.meta.machine || "?"} · ${head.meta.filecount} files · hash ${head.meta.hash.slice(0, 16)}… (piver ${head.meta.piver || "?"}, syncv ${head.meta.syncv || "?"})`,
);

if (!cfg.passwordObf) {
	console.log("NO SAVED PASSWORD — /sync diff would prompt interactively (probe aborts, exit 2)");
	process.exit(2);
}
const get = await getObject(s, SNAPSHOT_KEY);
if (!get.body) throw new Error("GET returned no body");
if (!get.meta || get.meta.hash !== head.meta.hash) {
	throw new Error("remote changed between HEAD and GET; no diff shown");
}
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

let payload;
try {
	payload = parsePayload(plaintext);
} catch (err) {
	console.log(`INCOMPATIBLE SNAPSHOT — ${(err as Error).message}`);
	process.exit(2);
}
const verified = verifyPayload(payload, head.meta.hash);
console.log(`decrypt   : ok (${verified.files.length} files), authenticated payload hash verified`);
const remoteFiles: Record<string, string> = Object.create(null) as Record<string, string>;
for (const f of verified.files) remoteFiles[f.path] = f.content;

if (verified.hash === localHash) {
	console.log("identical — authenticated decrypted payload verified");
} else {
	const diff = diffBatches(files, remoteFiles, payload.filtered);
	console.log("");
	console.log(renderDiff(diff).join("\n"));
}
console.log("");
console.log("PROBE OK — diff computed (read-only; nothing written)");
