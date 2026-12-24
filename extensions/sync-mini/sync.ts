/**
 * Sync orchestration: push preparation and payload application — PLAN.md §8.
 *
 * Split so the network layer (index.ts) stays thin and the critical safety
 * logic here is pure fs+crypto, fully testable without S3:
 *
 * - preparePush: collect batch (sync views) → serialize → encrypt → metadata.
 * - applyPayload: validate → verify hash → backup → MERGE remote views into
 *   the local real files → atomic write (0.3.0 merge semantics).
 *
 * Write safety (review #3/#6): payload paths must be batch members, the
 * recomputed view hash must equal the remote metadata hash BEFORE anything
 * is written, writes are temp+rename atomic, backups keep last 5.
 *
 * Merge semantics (0.3.0): the remote payload carries sync VIEWS; the local
 * real file keeps whatever the views filter out (settings ignored keys,
 * `*local*` entries, OAuth credentials, local-only api keys). A broken local
 * settings.json aborts the whole pull before any write; broken optional
 * files are replaced with the view + warning.
 */
import {
	access,
	mkdir,
	open,
	readFile,
	readdir,
	rename,
	rm,
	writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import {
	batchHash,
	buildMetadata,
	collectBatch,
	normalizeText,
	parsePayload,
	REQUIRED_FILE,
	serializePayload,
	sha256Hex,
	validatePayloadPaths,
	type BatchFile,
} from "./batch.ts";
import { encryptBlob } from "./crypto.ts";
import {
	canonicalize,
	deepMerge,
	isApiKeyEntry,
	keepFilteredParts,
} from "./views.ts";

/** How many timestamped backup dirs to keep (PLAN §8; prune on write). */
export const BACKUP_KEEP = 5;

// ── Push preparation (no network) ────────────────────────────────────────

export interface PreparePushOptions {
	agentDir: string;
	password: string;
	machine: string;
	piver: string;
	syncv: string;
}

export interface PreparePushResult {
	blob: Buffer;
	/** Bare metadata keys — putObject sends them as x-amz-meta-*. */
	metadata: Record<string, string>;
	batchHash: string;
	fileCount: number;
}

export async function preparePush(opts: PreparePushOptions): Promise<PreparePushResult> {
	const files = await collectBatch(opts.agentDir);
	const hash = batchHash(files);
	const payload = serializePayload(files);
	const blob = await encryptBlob(payload, opts.password);
	const metadata = buildMetadata({
		hash,
		machine: opts.machine,
		piver: opts.piver,
		syncv: opts.syncv,
		filecount: files.length,
	});
	return { blob, metadata, batchHash: hash, fileCount: files.length };
}

// ── Payload application (no network) ─────────────────────────────────────

export interface ApplyPayloadOptions {
	agentDir: string;
	payloadJson: string;
	/** Remote metadata batch hash — the recomputed hash must match exactly
	 *  (catches a push landing mid-pull or a wrong blob; review #3). */
	expectedHash: string;
	/** Backup replaced files first (keep last BACKUP_KEEP). Default true. */
	backup?: boolean;
}

export interface ApplyPayloadResult {
	/** Sorted paths written. */
	written: string[];
	/** Backup directory created (null when nothing was replaced / disabled). */
	backupDir: string | null;
	/** Non-fatal issues (broken optional local file replaced, …). */
	warnings: string[];
}

/** Local real-file state during a pull (pre-pass result). */
type LocalFile =
	| { kind: "absent" }
	| { kind: "parsed"; value: unknown }
	| { kind: "broken" };

function isObjectLike(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

async function readLocal(agentDir: string, path: string): Promise<LocalFile> {
	let raw: string;
	try {
		raw = await readFile(join(agentDir, path), "utf8");
	} catch {
		return { kind: "absent" };
	}
	try {
		return { kind: "parsed", value: JSON.parse(raw) };
	} catch {
		return { kind: "broken" };
	}
}

/**
 * Merge the remote view into the local real file. Returns the canonical
 * content to write. `extra` = the local parts the view would filter out
 * (ignored/local/OAuth entries) — preserved via deepMerge; auth.json also
 * keeps local-only api_key entries (overwrite-only decision, 0.3.0).
 */
function mergeView(path: string, viewContent: string, local: LocalFile, warnings: string[]): string {
	let viewObj: unknown;
	try {
		viewObj = JSON.parse(viewContent);
	} catch {
		throw new Error(`payload view for ${path} is not valid JSON`);
	}
	if (!isObjectLike(viewObj)) {
		throw new Error(`payload view for ${path} is not a JSON object`);
	}
	if (local.kind === "absent") return canonicalize(viewObj);
	if (local.kind === "broken") {
		warnings.push(
			`local ${path} was not valid JSON — replaced with the remote view (nothing preservable)`,
		);
		return canonicalize(viewObj);
	}

	const extra = keepFilteredParts(path, local.value);
	let merged = deepMerge(viewObj, isObjectLike(extra) ? extra : {});
	if (path === "auth.json") {
		// local-only api_key entries survive (remote api keys won above)
		if (isObjectLike(local.value)) {
			for (const [k, v] of Object.entries(local.value)) {
				if (isApiKeyEntry(v) && !(k in merged)) merged[k] = v;
			}
		}
	}
	return canonicalize(merged);
}

export async function applyPayload(opts: ApplyPayloadOptions): Promise<ApplyPayloadResult> {
	const payload = parsePayload(opts.payloadJson);
	validatePayloadPaths(payload.files); // rejects BEFORE any hashing/writing

	// Recompute the combined hash from the payload (contents re-normalized
	// defensively — idempotent for well-formed pushes).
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
	if (recomputed !== opts.expectedHash.toLowerCase()) {
		throw new Error(
			`payload hash mismatch — expected ${opts.expectedHash.slice(0, 16)}…, ` +
				`got ${recomputed.slice(0, 16)}… (remote changed mid-pull or blob is wrong); ` +
				`nothing written`,
		);
	}

	// Pre-pass: read + parse local real files BEFORE anything is written. A
	// broken settings.json (required file) aborts the whole pull; broken
	// optional files are noted and replaced with the view later.
	const locals = new Map<string, LocalFile>();
	for (const f of files) {
		const local = await readLocal(opts.agentDir, f.path);
		if (local.kind === "broken" && f.path === REQUIRED_FILE) {
			throw new Error(
				`local ${f.path} is not valid JSON — fix or restore it, then pull again (nothing written)`,
			);
		}
		locals.set(f.path, local);
	}

	const paths = files.map((f) => f.path).sort();
	const backupDir = opts.backup === false ? null : await backupExisting(opts.agentDir, paths);

	const warnings: string[] = [];
	for (const f of files) {
		const content = mergeView(f.path, f.content, locals.get(f.path) as LocalFile, warnings);
		// auth.json gets 0600 AT CREATION (review #6); others default mode.
		const mode = f.path === "auth.json" ? 0o600 : undefined;
		await atomicWrite(join(opts.agentDir, f.path), content, mode);
	}
	return { written: paths, backupDir, warnings };
}

// ── Write helpers ────────────────────────────────────────────────────────

/** Temp file + rename: a crash can never leave a half-written config. */
async function atomicWrite(path: string, content: string, mode?: number): Promise<void> {
	const tmp = `${path}.pisync-tmp`;
	const handle = await open(tmp, "w", mode);
	try {
		await handle.writeFile(content, "utf8");
		await handle.sync();
	} finally {
		await handle.close();
	}
	await rename(tmp, path);
}

/**
 * Copy existing files (that are about to be replaced) into
 * .sync-mini-backup/<timestamp>/ (dir 0700, files 0600 — they contain
 * plaintext auth.json secrets). Keeps the last BACKUP_KEEP dirs.
 * Returns null when nothing existed to back up.
 */
async function backupExisting(agentDir: string, paths: string[]): Promise<string | null> {
	const existing: string[] = [];
	for (const p of paths) {
		try {
			await access(join(agentDir, p));
			existing.push(p);
		} catch {
			// absent → nothing to back up for this path
		}
	}
	if (existing.length === 0) return null;

	const backupRoot = join(agentDir, ".sync-mini-backup");
	// ISO-8601 with separators stripped: lexicographically sortable = chronological
	const stamp = new Date().toISOString().replace(/[:.]/g, "-");
	const dir = join(backupRoot, stamp);

	await mkdir(dir, { recursive: true, mode: 0o700 });
	for (const p of existing) {
		const content = await readFile(join(agentDir, p), "utf8");
		await writeFile(join(dir, p), content, { encoding: "utf8", mode: 0o600 });
	}
	await pruneBackups(backupRoot);
	return dir;
}

async function pruneBackups(backupRoot: string): Promise<void> {
	let names: string[];
	try {
		const entries = await readdir(backupRoot, { withFileTypes: true });
		names = entries
			.filter((e) => e.isDirectory())
			.map((e) => e.name)
			.sort();
	} catch {
		return;
	}
	const excess = names.slice(0, Math.max(0, names.length - BACKUP_KEEP));
	for (const n of excess) {
		await rm(join(backupRoot, n), { recursive: true, force: true });
	}
}