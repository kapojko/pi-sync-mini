/**
 * Per-file local↔remote diff with secret masking — /sync diff (PLAN §8/§13).
 *
 * Pure module: no network, no fs, no pi imports — deterministic functions
 * over strings/objects, fully unit-testable.
 *
 * Secret masking (design decision, 0.2.0): any string value whose key name
 * contains a secret word (key / secret / token / password / credential /
 * access / refresh — matched on word boundaries after camelCase/snake_case/
 * dash splitting, so `exaApiKey` matches but `monkey` does not) is replaced
 * with a one-way fingerprint `[redacted len=N sha=XXXXXXXX]` (first 8 hex of
 * the value's SHA-256). Structural changes stay visible — provider logins
 * added/removed in auth.json, key rotation via fingerprint change — while no
 * secret material reaches the diff output. Both sides are masked AND
 * re-serialized canonically (2-space JSON), so formatting-only differences
 * collapse to a "formatting only" note. Unparseable content is hidden
 * entirely (hash/size summary only).
 *
 * Masking affects DIFF DISPLAY ONLY — /sync in / /sync out handle raw
 * content; nothing here ever writes files.
 */
import { createHash } from "node:crypto";
import { normalizeText, sha256Hex, type BatchFile } from "./batch.ts";

// ── Secret masking ───────────────────────────────────────────────────────

/** Key words that mark a value as secret (word-boundary match, see keyWords). */
const SECRET_WORDS = new Set([
	"key",
	"keys",
	"secret",
	"secrets",
	"token",
	"tokens",
	"password",
	"passwd",
	"credential",
	"credentials",
	"access",
	"refresh",
]);

/** Split a config key into lowercase words (camelCase / snake_case / kebab-case). */
export function keyWords(key: string): string[] {
	return key
		.replace(/([a-z0-9])([A-Z])/g, "$1 $2")
		.split(/[^A-Za-z0-9]+/)
		.map((w) => w.toLowerCase())
		.filter((w) => w.length > 0);
}

/** True when a key name looks like it holds a secret (word-list match). */
export function isSecretKey(key: string): boolean {
	return keyWords(key).some((w) => SECRET_WORDS.has(w));
}

/** One-way fingerprint of a secret value: byte length + first 8 hex of SHA-256. */
function fingerprint(value: string): string {
	const sha = createHash("sha256").update(value, "utf8").digest("hex").slice(0, 8);
	return `[redacted len=${Buffer.byteLength(value, "utf8")} sha=${sha}]`;
}

export interface MaskResult {
	/** Canonicalized (2-space JSON) masked text; null when content is unparseable. */
	text: string | null;
	/** Number of string values replaced with fingerprints. */
	maskedCount: number;
}

/**
 * Mask secret-looking string values and canonicalize formatting so both diff
 * sides compare apples-to-apples. Unparseable content → text null (the caller
 * hides that file's content entirely).
 */
export function maskSecrets(content: string): MaskResult {
	let parsed: unknown;
	try {
		parsed = JSON.parse(content);
	} catch {
		return { text: null, maskedCount: 0 };
	}
	let maskedCount = 0;
	const walk = (value: unknown): unknown => {
		if (Array.isArray(value)) return value.map(walk);
		if (typeof value === "object" && value !== null) {
			const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
			for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
				if (typeof v === "string" && isSecretKey(k)) {
					maskedCount++;
					out[k] = fingerprint(v);
				} else {
					out[k] = walk(v);
				}
			}
			return out;
		}
		return value;
	};
	return { text: JSON.stringify(walk(parsed), null, 2), maskedCount };
}

// ── Line diff (minimal unified style, 3 context lines) ───────────────────

type DiffOp = { kind: "eq" | "del" | "ins"; line: string };

/**
 * LCS-based edit script. Batch files are small config JSONs, so the O(n·m)
 * table is fine (no Myers needed; zero deps either way).
 */
function diffOps(a: string[], b: string[]): DiffOp[] {
	const n = a.length;
	const m = b.length;
	// dp[i][j] = LCS length of a[i..n) vs b[j..m)
	const dp: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
	for (let i = n - 1; i >= 0; i--) {
		for (let j = m - 1; j >= 0; j--) {
			dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
		}
	}
	const ops: DiffOp[] = [];
	let i = 0;
	let j = 0;
	while (i < n && j < m) {
		if (a[i] === b[j]) {
			ops.push({ kind: "eq", line: a[i] });
			i++;
			j++;
		} else if (dp[i + 1][j] >= dp[i][j + 1]) {
			ops.push({ kind: "del", line: a[i] });
			i++;
		} else {
			ops.push({ kind: "ins", line: b[j] });
			j++;
		}
	}
	while (i < n) ops.push({ kind: "del", line: a[i++] });
	while (j < m) ops.push({ kind: "ins", line: b[j++] });
	return ops;
}

/**
 * Minimal unified diff: changed lines plus `context` unchanged lines around
 * them, hunks separated by "@@". Prefixes: "-" removed (local), "+" added
 * (remote), " " unchanged. Identical input → empty array.
 */
export function lineDiff(a: string, b: string, context = 3): string[] {
	const ops = diffOps(a.split("\n"), b.split("\n"));
	const n = ops.length;
	const inHunk = new Array<boolean>(n).fill(false);
	for (let i = 0; i < n; i++) {
		if (ops[i].kind !== "eq") {
			for (let k = Math.max(0, i - context); k <= Math.min(n - 1, i + context); k++) {
				inHunk[k] = true;
			}
		}
	}
	const out: string[] = [];
	let i = 0;
	while (i < n) {
		if (!inHunk[i]) {
			i++;
			continue;
		}
		let j = i;
		while (j < n && inHunk[j]) j++;
		out.push("@@");
		for (let k = i; k < j; k++) {
			const op = ops[k];
			out.push(op.kind === "eq" ? ` ${op.line}` : op.kind === "del" ? `-${op.line}` : `+${op.line}`);
		}
		i = j;
	}
	return out;
}

// ── Batch diff ───────────────────────────────────────────────────────────

/** Max diff lines rendered per modified file (renderer truncates beyond). */
export const DIFF_LINE_CAP = 60;

export type FileStatus = "identical" | "modified" | "local-only" | "remote-only";

export interface FileDiff {
	path: string;
	status: FileStatus;
	localSha?: string;
	remoteSha?: string;
	localSize?: number;
	remoteSize?: number;
	/** Unified diff lines (masked content); null = hidden (unparseable file). */
	diffLines: string[] | null;
	/** True when diffLines was truncated at DIFF_LINE_CAP. */
	truncated: boolean;
	/** True when raw hashes differ but masked texts are equal (formatting only). */
	formattingOnly: boolean;
	/** Number of secret values fingerprinted across both sides. */
	maskedCount: number;
	/** Keys/entries the view rules stripped locally (dotted paths). */
	filteredLocal?: string[];
	/** Keys/entries the view rules stripped on the remote side (push report). */
	filteredRemote?: string[];
}

export interface DiffResult {
	identical: string[];
	modified: FileDiff[];
	localOnly: string[];
	remoteOnly: string[];
}

/**
 * Compare the local batch against the decrypted remote payload. Remote
 * content is CRLF→LF normalized defensively (pushes store normalized
 * content; idempotent). Classification is by normalized raw sha256; the line
 * diff runs on masked + canonicalized text.
 */
export function diffBatches(
	local: BatchFile[],
	remoteFiles: Record<string, string>,
	remoteFiltered?: Record<string, string[]>,
): DiffResult {
	const localMap = new Map(local.map((f) => [f.path, f]));
	const paths = [...new Set([...localMap.keys(), ...Object.keys(remoteFiles)])].sort();

	const result: DiffResult = { identical: [], modified: [], localOnly: [], remoteOnly: [] };

	for (const path of paths) {
		const lf = localMap.get(path);
		const remoteRaw = remoteFiles[path];

		if (remoteRaw === undefined) {
			if (lf) result.localOnly.push(path);
			continue;
		}
		if (lf === undefined) {
			result.remoteOnly.push(path);
			continue;
		}

		const remoteContent = normalizeText(remoteRaw);
		const remoteSha = sha256Hex(remoteContent);
		if (lf.sha256 === remoteSha) {
			result.identical.push(path);
			continue;
		}

		// modified — build the masked line diff
		const localMasked = maskSecrets(lf.content);
		const remoteMasked = maskSecrets(remoteContent);
		const maskedCount = localMasked.maskedCount + remoteMasked.maskedCount;

		let diffLines: string[] | null = null;
		let truncated = false;
		let formattingOnly = false;
		if (localMasked.text === null || remoteMasked.text === null) {
			// unparseable → hide content entirely (hash/size summary only)
		} else if (localMasked.text === remoteMasked.text) {
			formattingOnly = true;
			diffLines = [];
		} else {
			const full = lineDiff(localMasked.text, remoteMasked.text);
			truncated = full.length > DIFF_LINE_CAP;
			diffLines = truncated ? full.slice(0, DIFF_LINE_CAP) : full;
		}

		result.modified.push({
			path,
			status: "modified",
			localSha: lf.sha256,
			remoteSha,
			localSize: lf.size,
			remoteSize: Buffer.byteLength(remoteContent, "utf8"),
			diffLines,
			truncated,
			formattingOnly,
			maskedCount,
			filteredLocal: lf.filtered,
			filteredRemote: remoteFiltered?.[path],
		});
	}

	return result;
}

// ── Rendering ────────────────────────────────────────────────────────────

/**
 * Render the diff verdict as notify lines (counts, per-file diffs, one-sided
 * files). Lives here (pure) so /sync diff and the probes/tests share the
 * EXACT same rendering. Secret values only ever appear as fingerprints.
 */
export function renderDiff(diff: DiffResult): string[] {
	const lines = [
		`identical: ${diff.identical.length} · modified: ${diff.modified.length} · ` +
			`local-only: ${diff.localOnly.length} · remote-only: ${diff.remoteOnly.length}`,
	];
	for (const f of diff.modified) {
		lines.push(
			`~ ${f.path} (${f.localSize}B → ${f.remoteSize}B · sha ${f.localSha?.slice(0, 8)}… → ${f.remoteSha?.slice(0, 8)}…)`,
		);
		if (f.filteredLocal && f.filteredLocal.length > 0) {
			lines.push(`  local hidden by sync rules: ${f.filteredLocal.join(", ")}`);
		}
		if (f.filteredRemote && f.filteredRemote.length > 0) {
			lines.push(`  remote hidden by sync rules: ${f.filteredRemote.join(", ")}`);
		}
		if (f.maskedCount > 0) {
			lines.push(
				`  ${f.maskedCount} secret value${f.maskedCount === 1 ? "" : "s"} fingerprinted — values hidden`,
			);
		}
		if (f.formattingOnly) {
			lines.push("  content identical modulo formatting/whitespace");
		} else if (f.diffLines === null) {
			lines.push("  diff hidden — file is not valid JSON");
		} else if (f.diffLines.length === 0) {
			lines.push("  no textual difference");
		} else {
			lines.push("  (- local, + remote)");
			for (const l of f.diffLines) lines.push(`  ${l}`);
			if (f.truncated) lines.push(`  … truncated at ${DIFF_LINE_CAP} lines`);
		}
	}
	if (diff.localOnly.length > 0) {
		lines.push(`local-only (not on remote): ${diff.localOnly.join(", ")}`);
	}
	if (diff.remoteOnly.length > 0) {
		lines.push(`remote-only (not local): ${diff.remoteOnly.join(", ")}`);
	}
	return lines;
}