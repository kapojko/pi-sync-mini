/**
 * Sync orchestration: push preparation and payload application — PLAN.md §8.
 *
 * Split so the network layer (index.ts) stays thin and the critical safety
 * logic here is pure fs+crypto, fully testable without S3:
 *
 * - preparePush: collect batch → serialize → encrypt → build metadata.
 * - applyPayload: validate → verify hash → backup → atomic write.
 *
 * Write safety (review #3/#6): paths validated against the v1 allowlist,
 * recomputed batch hash must equal the remote metadata hash BEFORE anything
 * is written, writes are temp+rename atomic, backups keep last 5.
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
	serializePayload,
	sha256Hex,
	validatePayloadPaths,
	type BatchFile,
} from "./batch.ts";
import { encryptBlob } from "./crypto.ts";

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

	const paths = files.map((f) => f.path).sort();
	const backupDir = opts.backup === false ? null : await backupExisting(opts.agentDir, paths);

	for (const f of files) {
		// auth.json gets 0600 AT CREATION (review #6); others default mode.
		const mode = f.path === "auth.json" ? 0o600 : undefined;
		await atomicWrite(join(opts.agentDir, f.path), f.content, mode);
	}
	return { written: paths, backupDir };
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