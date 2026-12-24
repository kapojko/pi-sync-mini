/**
 * Config batch collection, hashing, payload (de)serialization, and S3
 * metadata build/parse — PLAN.md §3–§6 (0.4.0 curated scope).
 *
 * The batch is a FIXED set of pi-owned files (no wildcard scan): everything
 * syncs through per-file sync views (views.ts) — volatile/machine-local
 * parts stripped, keys canonically sorted. Hash, payload, and diff all
 * operate on views, so filtered differences never cause divergence.
 *
 * Pure module (fs + crypto only, no pi imports): the agent dir is a
 * parameter, never resolved here, so tests run against temporary dirs.
 * index.ts passes getAgentDir().
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { computeView } from "./views.ts";

// ── Batch definition (PLAN.md §3, 0.4.0 curated scope) ───────────────────

/**
 * The complete sync batch — pi's own config files only. Extension root
 * configs (trust.json, powershell-mini.json, web-mini.json, …) are NEVER
 * synced: a sync tool must not know plugins' configs, and a user-managed
 * whitelist would itself need syncing (the meta-problem). Machine-dependent
 * material inside these files is handled by sync views, not exclusion.
 * All but the first are optional (may not exist on a machine).
 */
export const FIXED_FILES = [
	"settings.json",
	"models.json",
	"auth.json",
	"keybindings.json",
] as const;

/** settings.json is required — absence means a broken agent dir. */
export const REQUIRED_FILE = "settings.json";

const FIXED_SET = new Set<string>(FIXED_FILES);

export interface BatchFile {
	/** Path relative to the agent dir; slash-separated, root level only. */
	path: string;
	/** Sync-view content (canonical: sorted keys, 2-space, trailing \n). */
	content: string;
	/** sha256 of the sync-view UTF-8 bytes, hex. */
	sha256: string;
	/** Sync-view byte length. */
	size: number;
	/** Dotted paths of keys/entries stripped by the view rules (diff sugar). */
	filtered?: string[];
}

/** Prefix for the combined-hash domain separation (PLAN.md §4). v2 = views. */
export const BATCH_VERSION = "pi-sync-batch-v2";

/** CRLF → LF (PLAN.md §4: the Win/Linux equalizer). Lone CRs left untouched. */
export function normalizeText(s: string): string {
	return s.replace(/\r\n/g, "\n");
}

export function sha256Hex(data: string): string {
	return createHash("sha256").update(data, "utf8").digest("hex");
}

function byPath(a: BatchFile, b: BatchFile): number {
	return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
}

/**
 * Collect the config batch from `agentDir` (PLAN.md §3, 0.4.0).
 * Deterministic: results sorted by path; each file stored as its sync view.
 * The required file (settings.json) must exist AND parse. Optional files are
 * skipped only when absent; unreadable or malformed present files abort the
 * batch instead of silently producing an incomplete snapshot.
 */
export interface CollectBatchOptions {
	/** Pull-side repair mode: skip malformed optional files so applyPayload can
	 * replace them with a warning. Read errors still abort. */
	skipBrokenOptional?: boolean;
}

export async function collectBatch(
	agentDir: string,
	opts: CollectBatchOptions = {},
): Promise<BatchFile[]> {
	const files: BatchFile[] = [];

	for (const path of FIXED_FILES) {
		const required = path === REQUIRED_FILE;
		let raw: string;
		try {
			raw = await readFile(join(agentDir, path), "utf8");
		} catch (err) {
			if ((err as NodeJS.ErrnoException).code === "ENOENT") {
				if (!required) continue; // optional: absent
				throw new Error(`required batch file missing: ${path} (${(err as Error).message})`);
			}
			throw new Error(
				`${required ? "required" : "optional"} batch file unreadable: ${path} — ${(err as Error).message}`,
			);
		}
		let view;
		try {
			view = computeView(path, raw);
		} catch (err) {
			if (!required && opts.skipBrokenOptional) continue;
			throw new Error(
				`${required ? "required" : "optional"} batch file unreadable: ${path} — ${(err as Error).message}`,
			);
		}
		files.push({
			path,
			content: view.content,
			sha256: sha256Hex(view.content),
			size: Buffer.byteLength(view.content, "utf8"),
			filtered: view.filtered,
		});
	}

	files.sort(byPath);
	return files;
}

/**
 * Combined batch hash (PLAN.md §4) — the authenticated payload hash:
 * sha256("pi-sync-batch-v2\n" + sorted "path:sha256\n" lines).
 */
export function batchHash(files: BatchFile[]): string {
	const lines = [...files].sort(byPath).map((f) => `${f.path}:${f.sha256}`).join("\n");
	return createHash("sha256").update(`${BATCH_VERSION}\n${lines}\n`, "utf8").digest("hex");
}

// ── Payload (de)serialization (PLAN.md §5) ───────────────────────────────

export interface SyncPayload {
	v: 3;
	/** Authenticated combined hash; plaintext S3 metadata is only a hint. */
	hash: string;
	/** Sync-view contents, keyed by batch path. */
	files: Record<string, string>;
	/** Push-side filter report (dotted paths per file) — diff annotation sugar. */
	filtered?: Record<string, string[]>;
}

export function serializePayload(files: BatchFile[]): string {
	const payload: SyncPayload = {
		v: 3,
		hash: batchHash(files),
		files: Object.create(null) as Record<string, string>,
	};
	const filtered: Record<string, string[]> = Object.create(null) as Record<string, string[]>;
	for (const f of files) {
		payload.files[f.path] = f.content;
		if (f.filtered && f.filtered.length > 0) filtered[f.path] = f.filtered;
	}
	if (Object.keys(filtered).length > 0) payload.filtered = filtered;
	return JSON.stringify(payload);
}

/** Parse + shape-validate a decrypted v3 payload. Legacy snapshots are
 * intentionally rejected; the single test record is migrated separately. */
export function parsePayload(json: string): SyncPayload {
	const obj: unknown = JSON.parse(json);
	if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
		throw new Error("payload: not an object");
	}
	const p = obj as { v?: unknown; hash?: unknown; files?: unknown; filtered?: unknown };
	if (p.v !== 3) {
		throw new Error(
			p.v === 1 || p.v === 2
				? `payload: legacy v${String(p.v)} snapshot is not supported — run /sync out on the source machine to re-push`
				: `payload: unsupported version ${String(p.v)}`,
		);
	}
	if (typeof p.hash !== "string" || !/^[0-9a-f]{64}$/i.test(p.hash)) {
		throw new Error("payload: authenticated hash missing or malformed");
	}
	if (typeof p.files !== "object" || p.files === null || Array.isArray(p.files)) {
		throw new Error("payload: files map missing");
	}
	for (const [k, val] of Object.entries(p.files as Record<string, unknown>)) {
		if (typeof val !== "string") throw new Error(`payload: non-string content for ${k}`);
	}
	if (p.filtered !== undefined) {
		if (typeof p.filtered !== "object" || p.filtered === null || Array.isArray(p.filtered)) {
			throw new Error("payload: filtered map malformed");
		}
		for (const [k, val] of Object.entries(p.filtered as Record<string, unknown>)) {
			if (!FIXED_SET.has(k) || !Object.prototype.hasOwnProperty.call(p.files, k)) {
				throw new Error(`payload: filtered entry for unknown file ${k}`);
			}
			if (!Array.isArray(val) || val.some((x) => typeof x !== "string")) {
				throw new Error(`payload: filtered entries for ${k} malformed`);
			}
		}
	}
	return obj as SyncPayload;
}

/**
 * Validate decrypted payload paths BEFORE writing (PLAN §8 write safety).
 * 0.4.0: membership in the curated batch is the whole check — any path
 * outside the four pi-owned files (traversal, subfolders, drive letters,
 * excluded names, pi-sync-mini.json itself, arbitrary new files) is
 * rejected. GCM already authenticates; this is defense in depth.
 */
export function validatePayloadPaths(files: Record<string, string>): void {
	if (!Object.prototype.hasOwnProperty.call(files, REQUIRED_FILE)) {
		throw new Error(`payload: required ${REQUIRED_FILE} is missing`);
	}
	for (const p of Object.keys(files)) {
		if (!FIXED_SET.has(p)) {
			throw new Error(`payload: path not in sync batch: ${p}`);
		}
	}
}

export interface VerifiedPayload {
	payload: SyncPayload;
	files: BatchFile[];
	hash: string;
}

/** Verify the hash inside the authenticated payload, then optionally check
 * the plaintext HEAD/GET metadata as a consistency hint. */
export function verifyPayload(payload: SyncPayload, expectedHash?: string): VerifiedPayload {
	validatePayloadPaths(payload.files);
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
	if (payload.hash.toLowerCase() !== recomputed) {
		throw new Error(
			`payload hash mismatch — authenticated hash ${payload.hash.slice(0, 16)}…, ` +
				`recomputed ${recomputed.slice(0, 16)}…`,
		);
	}
	if (expectedHash && expectedHash.toLowerCase() !== recomputed) {
		throw new Error(
			`payload hash mismatch — remote metadata ${expectedHash.slice(0, 16)}…, ` +
				`authenticated payload ${recomputed.slice(0, 16)}…`,
		);
	}
	return { payload, files, hash: recomputed };
}

// ── S3 user metadata (PLAN.md §6) ────────────────────────────────────────

/** Plaintext remote summary carried in `x-amz-meta-*` headers (no body). */
export interface SyncMetadata {
	hash: string; // combined batch hash — plaintext consistency hint only
	created: string; // ISO-8601 push time
	machine: string; // machine alias (decoded)
	piver: string; // pi version
	syncv: string; // pi-sync-mini version
	filecount: string; // batch file count (decimal string)
}

const META_PREFIX = "x-amz-meta-";
const HEX64 = /^[0-9a-f]{64}$/i;
const META_KEY = /^[a-z0-9-]+$/;

/**
 * x-amz-meta values must be printable ASCII (PLAN §14): trim; if the alias
 * contains non-ASCII, base64-encode it and set machineb64=1 (review-driven
 * sanitization).
 */
export function sanitizeMachine(raw: string): { value: string; encoded: boolean } {
	const trimmed = raw.trim();
	if (/^[\x20-\x7E]*$/.test(trimmed)) return { value: trimmed, encoded: false };
	return { value: Buffer.from(trimmed, "utf8").toString("base64"), encoded: true };
}

/** Build the x-amz-meta-* map for a PUT (keys lowercase per S3 convention). */
export function buildMetadata(opts: {
	hash: string;
	created?: string;
	machine: string;
	piver: string;
	syncv: string;
	filecount: number;
}): Record<string, string> {
	if (!HEX64.test(opts.hash)) throw new Error(`metadata: invalid batch hash: ${opts.hash}`);
	const m = sanitizeMachine(opts.machine);
	const meta: Record<string, string> = {
		"hash": opts.hash.toLowerCase(),
		"created": opts.created ?? new Date().toISOString(),
		"machine": m.value,
		"machineb64": m.encoded ? "1" : "0",
		"piver": opts.piver,
		"syncv": opts.syncv,
		"filecount": String(opts.filecount),
	};
	for (const k of Object.keys(meta)) {
		if (!META_KEY.test(k)) throw new Error(`metadata: invalid key: ${k}`);
	}
	return meta;
}

/**
 * Parse metadata from response headers (record of header name → value; the
 * s3 layer adapts fetch Headers to this). Returns null when absent or
 * malformed (no valid `hash`) — callers must distinguish an existing object
 * with invalid metadata from a 404; metadata is only a consistency hint.
 */
export function parseMetadata(headers: Record<string, string>): SyncMetadata | null {
	const lower: Record<string, string> = {};
	for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
	const get = (key: string): string | undefined => lower[META_PREFIX + key];

	const hash = get("hash");
	if (!hash || !HEX64.test(hash)) return null;

	let machine = get("machine") ?? "";
	if (get("machineb64") === "1") {
		try {
			machine = Buffer.from(machine, "base64").toString("utf8");
		} catch {
			// keep raw value if base64 is garbage
		}
	}
	return {
		hash: hash.toLowerCase(),
		created: get("created") ?? "",
		machine,
		piver: get("piver") ?? "",
		syncv: get("syncv") ?? "",
		filecount: get("filecount") ?? "0",
	};
}