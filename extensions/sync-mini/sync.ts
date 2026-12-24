/**
 * Sync orchestration: push preparation and transactional payload application.
 *
 * Pushes collect one immutable batch for both confirmation and upload. Pulls
 * verify the authenticated payload, prepare every merged file in memory, back
 * up originals, stage all temporary files, and roll back committed files if a
 * later rename fails. A process crash can still leave a partially committed
 * batch; the plaintext backup directory is the recovery point.
 */
import {
	chmod,
	mkdir,
	open,
	readFile,
	readdir,
	rename,
	rm,
	writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import {
	batchHash,
	buildMetadata,
	collectBatch,
	parsePayload,
	REQUIRED_FILE,
	serializePayload,
	verifyPayload,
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

// ── Push preparation (no network) ───────────────────────────────────────

export interface PreparePushOptions {
	agentDir: string;
	/** Optional pre-collected batch, used to keep confirmation and upload identical. */
	files?: BatchFile[];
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
	const files = opts.files ?? (await collectBatch(opts.agentDir));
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

// ── Payload application (no network) ────────────────────────────────────

export interface ApplyPayloadOptions {
	agentDir: string;
	payloadJson: string;
	/** Optional plaintext HEAD/GET metadata hash, checked as a consistency hint. */
	expectedHash?: string;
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

/** Local real-file state during a pull (pre-pass result). Raw text is retained
 * for rollback even when backup creation is disabled. */
type LocalFile =
	| { kind: "absent" }
	| { kind: "parsed"; value: unknown; raw: string }
	| { kind: "broken"; raw: string };

function isObjectLike(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

async function readLocal(agentDir: string, path: string): Promise<LocalFile> {
	let raw: string;
	try {
		raw = await readFile(join(agentDir, path), "utf8");
	} catch (err) {
		if ((err as NodeJS.ErrnoException).code === "ENOENT") return { kind: "absent" };
		throw new Error(`cannot read local ${path}: ${(err as Error).message}`);
	}
	try {
		const value: unknown = JSON.parse(raw);
		if (typeof value !== "object" || value === null || Array.isArray(value)) {
			return { kind: "broken", raw };
		}
		return { kind: "parsed", value, raw };
	} catch {
		return { kind: "broken", raw };
	}
}

/** Merge one remote view into its local real file. All calls complete before
 * any backup or write, so malformed remote JSON cannot cause partial output. */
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
	const merged = deepMerge(viewObj, isObjectLike(extra) ? extra : {});
	if (path === "auth.json" && isObjectLike(local.value)) {
		// Local-only API keys survive; remote API keys win shared names.
		for (const [k, v] of Object.entries(local.value)) {
			if (isApiKeyEntry(v) && !Object.prototype.hasOwnProperty.call(merged, k)) {
				Object.defineProperty(merged, k, {
					value: v,
					enumerable: true,
					configurable: true,
					writable: true,
				});
			}
		}
	}
	return canonicalize(merged);
}

interface PreparedFile {
	path: string;
	content: string;
	local: LocalFile;
}

export async function applyPayload(opts: ApplyPayloadOptions): Promise<ApplyPayloadResult> {
	const payload = parsePayload(opts.payloadJson);
	const verified = verifyPayload(payload, opts.expectedHash);
	const files = [...verified.files].sort((a, b) => a.path.localeCompare(b.path));

	// Read and parse every local file before creating backups or writing.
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

	// Prepare all output in memory. This catches malformed remote views before
	// the backup/write phase and makes the commit phase a simple rename loop.
	const warnings: string[] = [];
	const prepared: PreparedFile[] = files.map((f) => ({
		path: f.path,
		content: mergeView(f.path, f.content, locals.get(f.path) as LocalFile, warnings),
		local: locals.get(f.path) as LocalFile,
	}));
	const paths = prepared.map((f) => f.path);
	const backupDir =
		opts.backup === false ? null : await backupExisting(opts.agentDir, prepared);
	await writeBatch(opts.agentDir, prepared);
	return { written: paths, backupDir, warnings };
}

// ── Write helpers ───────────────────────────────────────────────────────

/** Write one file through a unique, exclusive temp file and rename it. */
async function atomicWrite(path: string, content: string, mode?: number): Promise<void> {
	const tmp = `${path}.${randomUUID()}.pisync-tmp`;
	try {
		const handle = await open(tmp, "wx", mode);
		try {
			await handle.writeFile(content, "utf8");
			await handle.sync();
			if (mode !== undefined && process.platform !== "win32") await handle.chmod(mode);
		} finally {
			await handle.close();
		}
		await rename(tmp, path);
	} catch (err) {
		await rm(tmp, { force: true }).catch(() => {});
		throw err;
	}
}

interface StagedFile {
	entry: PreparedFile;
	target: string;
	tmp: string;
	committed: boolean;
}

/** Stage every output first, then rename. If a rename fails, restore all
 * already committed files from the raw pre-pass contents. */
async function writeBatch(agentDir: string, entries: PreparedFile[]): Promise<void> {
	const staged: StagedFile[] = [];
	const committed: StagedFile[] = [];
	try {
		for (const entry of entries) {
			const target = join(agentDir, entry.path);
			const item: StagedFile = {
				entry,
				target,
				tmp: `${target}.${randomUUID()}.pisync-tmp`,
				committed: false,
			};
			staged.push(item);
			const mode = entry.path === "auth.json" ? 0o600 : undefined;
			const handle = await open(item.tmp, "wx", mode);
			try {
				await handle.writeFile(entry.content, "utf8");
				await handle.sync();
				if (mode !== undefined && process.platform !== "win32") await handle.chmod(mode);
			} finally {
				await handle.close();
			}
		}
		for (const item of staged) {
			await rename(item.tmp, item.target);
			item.committed = true;
			committed.push(item);
		}
	} catch (err) {
		const rollbackErrors: string[] = [];
		for (const item of [...committed].reverse()) {
			try {
				if (item.entry.local.kind === "absent") {
					await rm(item.target, { force: true });
				} else {
					await atomicWrite(
						item.target,
						item.entry.local.raw,
						item.entry.path === "auth.json" ? 0o600 : undefined,
					);
				}
			} catch (rollbackErr) {
				rollbackErrors.push(`${item.entry.path}: ${(rollbackErr as Error).message}`);
			}
		}
		if (rollbackErrors.length > 0) {
			throw new Error(
				`${(err as Error).message}; rollback also failed for ${rollbackErrors.join("; ")}`,
			);
		}
		throw err;
	} finally {
		for (const item of staged) {
			if (!item.committed) await rm(item.tmp, { force: true }).catch(() => {});
		}
	}
}

/** Copy existing files into a unique, private backup directory. */
async function backupExisting(agentDir: string, entries: PreparedFile[]): Promise<string | null> {
	if (!entries.some((e) => e.local.kind !== "absent")) return null;
	const backupRoot = join(agentDir, ".sync-mini-backup");
	const stamp = `${new Date().toISOString().replace(/[:.]/g, "-")}-${randomUUID()}`;
	const dir = join(backupRoot, stamp);
	await mkdir(dir, { recursive: true, mode: 0o700 });
	if (process.platform !== "win32") {
		await chmod(backupRoot, 0o700);
		await chmod(dir, 0o700);
	}
	for (const entry of entries) {
		if (entry.local.kind === "absent") continue;
		const backupPath = join(dir, entry.path);
		await writeFile(backupPath, entry.local.raw, {
			encoding: "utf8",
			mode: 0o600,
			flag: "wx",
		});
		if (process.platform !== "win32") await chmod(backupPath, 0o600);
	}
	await pruneBackups(backupRoot);
	return dir;
}

async function pruneBackups(backupRoot: string): Promise<void> {
	let names: string[];
	try {
		const entries = await readdir(backupRoot, { withFileTypes: true });
		names = entries.filter((e) => e.isDirectory()).map((e) => e.name).sort();
	} catch {
		return;
	}
	const excess = names.slice(0, Math.max(0, names.length - BACKUP_KEEP));
	for (const n of excess) {
		await rm(join(backupRoot, n), { recursive: true, force: true });
	}
}
