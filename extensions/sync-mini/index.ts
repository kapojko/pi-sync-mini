/**
 * pi-sync-mini — sync pi user configuration across machines via an
 * S3-compatible bucket. See PLAN.md for the full design.
 *
 * Commands:
 *   /sync          → status (local batch + remote verdict)
 *   /sync auth     → configure endpoint / keys / bucket / prefix / password
 *   /sync in       → pull: decrypt remote snapshot, MERGE sync views into
 *                    local files (filtered-out local parts preserved),
 *                    backup + atomic write; prints a /reload hint (0.3.0:
 *                    no auto-reload — consistent with manual config edits)
 *   /sync out      → push encrypted local batch (plain last-write-wins)
 *   /sync diff     → per-file local↔remote comparison (line diffs, secrets
 *                    fingerprinted; password only needed when diverged)
 *
 * Config management (reconfigure / change password / clear credentials /
 * forget) lives exclusively in the /sync auth menu.
 */
import {
	VERSION,
	getAgentDir,
	type ExtensionAPI,
	type ExtensionCommandContext,
} from "@earendil-works/pi-coding-agent";
import {
	batchHash,
	collectBatch,
	normalizeText,
	parsePayload,
	sha256Hex,
	type BatchFile,
} from "./batch.ts";
import { DecryptError, decryptBlob, weakPasswordWarning } from "./crypto.ts";
import { applyPayload, preparePush } from "./sync.ts";
import { diffBatches, renderDiff } from "./diff.ts";
import {
	deobfuscatePassword,
	defaultConfigPath,
	defaultMachineAlias,
	deleteSyncConfig,
	isConfigured,
	loadSyncConfig,
	obfuscatePassword,
	s3Settings,
	saveSyncConfig,
	validateSyncConfig,
	type SyncConfig,
} from "./config.ts";
import { SNAPSHOT_KEY, getObject, headObject, putObject } from "./s3.ts";

const EXT_VERSION = "0.3.0";

/** Remote hashes already notified this process (review #11: one notice per
 *  divergence per process, even across reloads). */
const notifiedRemoteHashes = new Set<string>();

export default function (pi: ExtensionAPI) {
	// PLAN §9: silent startup divergence check. Only on reason "startup"
	// (skips reload/new/resume/fork); fire-and-forget; all failures silent.
	pi.on("session_start", async (event, ctx) => {
		if (event.reason !== "startup") return;
		void (async () => {
			try {
				const cfg = await loadSyncConfig(defaultConfigPath());
				if (!isConfigured(cfg)) return;
				const files = await collectBatch(getAgentDir());
				const localHash = batchHash(files);
				const { meta } = await headObject(s3Settings(cfg), SNAPSHOT_KEY, 3000);
				if (!meta || meta.hash === localHash) return;
				if (notifiedRemoteHashes.has(meta.hash)) return;
				notifiedRemoteHashes.add(meta.hash);
				ctx.ui.notify(
					`pi-sync-mini: remote config differs (pushed ${meta.created || "?"} from ${meta.machine || "?"}) — run /sync status`,
					"warning",
				);
			} catch {
				// offline / unconfigured / any failure: silent by design (PLAN §9)
			}
		})();
	});

	pi.registerCommand("sync", {
		description:
			"Sync pi configuration via S3-compatible storage (status | auth | in | out | diff)",
		getArgumentCompletions: (prefix: string) => {
			// Complete the subcommand token only (sibling-extension pattern;
			// pi-tui replaces the whole argument text with item.value).
			const text = prefix.trimStart().toLowerCase();
			if (text.includes(" ")) return null;
			const subs = ["status", "auth", "in", "out", "diff"];
			const matches = subs.filter((s) => s.startsWith(text));
			return matches.length > 0
				? matches.map((s) => ({ value: s, label: `/sync ${s}` }))
				: null;
		},
		handler: async (args, ctx) => {
			const sub = (args.trim().split(/\s+/)[0] ?? "").toLowerCase();
			try {
				switch (sub) {
					case "":
					case "status":
						await cmdStatus(ctx);
						break;
					case "auth":
						await cmdAuth(ctx);
						break;
					case "in":
						await cmdSyncIn(ctx);
						break;
					case "out":
						await cmdSyncOut(ctx);
						break;
					case "diff":
						await cmdDiff(ctx);
						break;
					default:
						ctx.ui.notify(
							`pi-sync-mini: unknown subcommand "${sub}" — use status | auth | in | out | diff`,
							"warning",
						);
				}
			} catch (err) {
				ctx.ui.notify(`pi-sync-mini: ${(err as Error).message}`, "error");
			}
		},
	});
}

// ── /sync status ─────────────────────────────────────────────────────────

async function cmdStatus(ctx: ExtensionCommandContext): Promise<void> {
	const lines = [`pi-sync-mini — status (ext ${EXT_VERSION}, pi ${VERSION})`];

	let files;
	try {
		files = await collectBatch(getAgentDir());
	} catch (err) {
		ctx.ui.notify(`pi-sync-mini: batch error — ${(err as Error).message}`, "error");
		return;
	}
	const localHash = batchHash(files);
	lines.push(`local: ${files.length} files · batch hash ${localHash.slice(0, 16)}…`);

	const cfg = await loadSyncConfig(defaultConfigPath());
	if (!isConfigured(cfg)) {
		lines.push("remote: not configured — run /sync auth");
		ctx.ui.notify(lines.join("\n"), "info");
		return;
	}

	lines.push(`remote: ${cfg.endpoint} · bucket ${cfg.bucket} · prefix ${cfg.prefix}`);
	try {
		const { status, meta } = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
		if (status === 404 || !meta) {
			lines.push("remote: no snapshot yet — /sync out to create one");
		} else if (meta.hash === localHash) {
			lines.push(`remote: IN SYNC (pushed ${meta.created || "?"} from ${meta.machine || "?"})`);
		} else {
			lines.push(
				`remote: DIVERGED — pushed ${meta.created || "?"} from ${meta.machine || "?"}, ` +
					`hash ${meta.hash.slice(0, 16)}…, ${meta.filecount} files`,
			);
			lines.push("  → /sync in (take remote) or /sync out (push local)");
		}
	} catch (err) {
		lines.push(`remote: ERROR — ${(err as Error).message}`);
	}
	if (cfg.lastSync) {
		lines.push(
			`last sync: ${cfg.lastSync.direction} at ${cfg.lastSync.at} from ${cfg.lastSync.machine}`,
		);
	}
	ctx.ui.notify(lines.join("\n"), "info");
}

// ── /sync auth ───────────────────────────────────────────────────────────

async function cmdAuth(ctx: ExtensionCommandContext): Promise<void> {
	const path = defaultConfigPath();
	const existing = await loadSyncConfig(path);

	if (isConfigured(existing)) {
		const choice = await ctx.ui.select("pi-sync-mini is configured", [
			"Reconfigure",
			"Change password",
			"Clear credentials",
			"Forget (delete config file)",
			"Cancel",
		]);
		if (choice === undefined || choice === "Cancel") {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return;
		}
		if (choice === "Change password") {
			await changePassword(ctx, existing, path);
			return;
		}
		if (choice === "Forget (delete config file)") {
			await cmdForget(ctx); // its own confirm dialog gates the deletion
			return;
		}
		if (choice === "Clear credentials") {
			// PLAN §8: drop connection fields; KEEP machine + lastSync history.
			const cleared: SyncConfig = {
				endpoint: "",
				region: existing.region,
				bucket: "",
				prefix: "",
				accessKeyId: "",
				secretAccessKey: "",
				machine: existing.machine,
			};
			if (existing.lastSync) cleared.lastSync = existing.lastSync;
			await saveSyncConfig(path, cleared);
			ctx.ui.notify(
				"pi-sync-mini: credentials cleared (machine + sync history kept; " +
					"'Forget (delete config file)' in /sync auth removes the file)",
				"info",
			);
			return;
		}
		// fall through → Reconfigure
	}
	await authWizard(ctx, existing, path);
}

async function authWizard(
	ctx: ExtensionCommandContext,
	existing: SyncConfig | null,
	path: string,
): Promise<void> {
	ctx.ui.notify("pi-sync-mini: setup wizard (Escape cancels at any step)", "info");

	const ask = async (title: string, placeholder: string): Promise<string | undefined> => {
		const v = await ctx.ui.input(title, placeholder);
		if (v === undefined) ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return v;
	};

	const endpoint = await ask("S3 endpoint URL", existing?.endpoint || "https://s3.example.com");
	if (endpoint === undefined) return;
	const region = await ask("Region", existing?.region || "us-east-1");
	if (region === undefined) return;
	const bucket = await ask("Bucket", existing?.bucket || "");
	if (bucket === undefined) return;
	const accessKeyId = await ask("Access key ID", existing?.accessKeyId || "");
	if (accessKeyId === undefined) return;
	const secretAccessKey = await ask("Secret access key", existing?.secretAccessKey || "");
	if (secretAccessKey === undefined) return;
	// Machine alias last-but-one (user decision): placeholder = existing alias,
	// or <hostname>_<os> default; empty input accepts the placeholder.
	const machineDefault = existing?.machine || defaultMachineAlias();
	const machineInput = await ask("Machine alias (empty = default)", machineDefault);
	if (machineInput === undefined) return;
	const machine = machineInput.trim() === "" ? machineDefault : machineInput.trim();
	// Config name (object prefix) — grouped with the machine/password tail.
	const prefix = await ask("Config name (object prefix in bucket)", existing?.prefix || "");
	if (prefix === undefined) return;

	// Password step (PLAN §5/§8; review #8: change-while-remote-exists warning).
	let passwordObf = existing?.passwordObf;
	const pwOptions = ["Enter new password"];
	if (existing?.passwordObf) pwOptions.push("Keep current");
	pwOptions.push("Skip — prompt on every sync");
	const pwChoice = await ctx.ui.select("Sync password", pwOptions);
	if (pwChoice === undefined) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	if (pwChoice === "Enter new password") {
		const pw = await ctx.ui.input("New password", "(typed visibly — no masking in pi v1)");
		if (pw === undefined) {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return;
		}
		if (pw.length === 0) throw new Error("password must not be empty");
		const weak = weakPasswordWarning(pw);
		if (weak) ctx.ui.notify(`pi-sync-mini: warning — ${weak}`, "warning");
		passwordObf = obfuscatePassword(pw);
	} else if (pwChoice === "Skip — prompt on every sync") {
		passwordObf = undefined;
	}
	// "Keep current" → passwordObf remains existing?.passwordObf

	const cfg = validateSyncConfig({
		endpoint,
		region,
		bucket,
		prefix,
		accessKeyId,
		secretAccessKey,
		machine,
		...(passwordObf ? { passwordObf } : {}),
		...(existing?.lastSync ? { lastSync: existing.lastSync } : {}),
	});

	// Connection test (PLAN §8): GET snapshot.enc — 200/404 = OK; anything else
	// throws S3Error carrying the provider's XML error detail → caught by the
	// command wrapper → config NOT saved. GET (not HEAD) so error bodies are
	// readable — HEAD error responses carry no body by HTTP spec.
	const test = await getObject(s3Settings(cfg), SNAPSHOT_KEY);
	const remoteExists = test.status === 200;

	if (
		remoteExists &&
		existing?.passwordObf &&
		passwordObf &&
		passwordObf !== existing.passwordObf
	) {
		ctx.ui.notify(
			"pi-sync-mini: WARNING — password changed while a remote snapshot exists; " +
				"the remote stays undecryptable until the next /sync out",
			"warning",
		);
	}

	await saveSyncConfig(path, cfg);
	ctx.ui.notify(
		`pi-sync-mini: configured — ${cfg.endpoint} / ${cfg.bucket} / ${cfg.prefix} ` +
			`(connection OK; ${remoteExists ? "remote snapshot exists" : "no remote snapshot yet"})`,
		"info",
	);
}

/**
 * /sync auth → "Change password": password-only fast path, all other fields
 * kept as-is. No connection test (fields unchanged → offline-friendly). The
 * undecryptable-remote warning is unconditional: correct whenever a snapshot
 * exists, and we don't want a network roundtrip just for a warning. Empty
 * input = keep current (the wizard's password step instead rejects empty).
 */
async function changePassword(
	ctx: ExtensionCommandContext,
	existing: SyncConfig,
	path: string,
): Promise<void> {
	const pw = await ctx.ui.input(
		"New sync password",
		"(typed visibly — no masking in pi v1; empty = keep current)",
	);
	if (pw === undefined) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	if (pw.trim() === "") {
		ctx.ui.notify("pi-sync-mini: empty input — password unchanged", "info");
		return;
	}
	const weak = weakPasswordWarning(pw);
	if (weak) ctx.ui.notify(`pi-sync-mini: warning — ${weak}`, "warning");

	await saveSyncConfig(path, { ...existing, passwordObf: obfuscatePassword(pw) });
	ctx.ui.notify(
		"pi-sync-mini: password changed — an existing remote snapshot stays undecryptable " +
			"until the next /sync out (run it now to re-encrypt the remote)",
		"warning",
	);
}

// ── Forget (auth menu only — no standalone command) ─────────────────────

async function cmdForget(ctx: ExtensionCommandContext): Promise<void> {
	const ok = await ctx.ui.confirm(
		"Delete pi-sync-mini config?",
		"Removes endpoint/keys/password from this machine. The remote snapshot is untouched.",
	);
	if (!ok) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	await deleteSyncConfig(defaultConfigPath());
	ctx.ui.notify("pi-sync-mini: config file deleted", "info");
}

// ── /sync out ─────────────────────────────────────────────────────────

async function cmdSyncOut(ctx: ExtensionCommandContext): Promise<void> {
	const path = defaultConfigPath();
	const cfg = await loadSyncConfig(path);
	if (!isConfigured(cfg)) {
		ctx.ui.notify("pi-sync-mini: not configured — run /sync auth first", "warning");
		return;
	}

	const password = cfg.passwordObf
		? deobfuscatePassword(cfg.passwordObf)
		: await ctx.ui.input("Sync password (push)", "(typed visibly — no masking in pi v1)");
	if (password === undefined) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	if (password.length === 0) throw new Error("password must not be empty");

	// confirm summary carries file count + combined hash (review #15)
	const files = await collectBatch(getAgentDir());
	const localHash = batchHash(files);
	const ok = await ctx.ui.confirm(
		"Push local config to S3?",
		`Overwrites the remote snapshot (last-write-wins).\n` +
			`${files.length} files · batch hash ${localHash.slice(0, 16)}…\n` +
			`target: ${cfg.endpoint} / ${cfg.bucket} / ${cfg.prefix}`,
	);
	if (!ok) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}

	const prepared = await preparePush({
		agentDir: getAgentDir(),
		password,
		machine: cfg.machine,
		piver: VERSION,
		syncv: EXT_VERSION,
	});
	await putObject(s3Settings(cfg), prepared.blob, { metadata: prepared.metadata });

	cfg.lastSync = {
		direction: "out",
		batchHash: prepared.batchHash,
		at: new Date().toISOString(),
		machine: cfg.machine,
	};
	await saveSyncConfig(path, cfg);
	ctx.ui.notify(
		`pi-sync-mini: pushed ${prepared.fileCount} files · hash ${prepared.batchHash.slice(0, 16)}…`,
		"info",
	);
}

// ── /sync in ───────────────────────────────────────────────────────────

async function cmdSyncIn(ctx: ExtensionCommandContext): Promise<void> {
	const path = defaultConfigPath();
	const cfg = await loadSyncConfig(path);
	if (!isConfigured(cfg)) {
		ctx.ui.notify("pi-sync-mini: not configured — run /sync auth first", "warning");
		return;
	}

	const files = await collectBatch(getAgentDir());
	const localHash = batchHash(files);

	const { meta } = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
	if (!meta) {
		ctx.ui.notify(
			"pi-sync-mini: no remote snapshot — nothing to pull (use /sync out to create one)",
			"warning",
		);
		return;
	}
	if (meta.hash === localHash) {
		ctx.ui.notify("pi-sync-mini: already in sync — nothing to do", "info");
		return;
	}

	const ok = await ctx.ui.confirm(
		"Pull remote config from S3?",
		`Overwrites local files (overwrite-only — no deletions).\n` +
			`remote: pushed ${meta.created || "?"} from ${meta.machine || "?"} · ${meta.filecount} files · hash ${meta.hash.slice(0, 16)}…\n` +
			`local:  ${files.length} files · hash ${localHash.slice(0, 16)}…`,
	);
	if (!ok) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}

	const blobRes = await getObject(s3Settings(cfg), SNAPSHOT_KEY);
	if (!blobRes.body) throw new Error("remote snapshot body missing");

	const plaintext = await decryptWithRetry(ctx, cfg, blobRes.body, "pull");
	if (plaintext === null) return;

	const result = await applyPayload({
		agentDir: getAgentDir(),
		payloadJson: plaintext,
		expectedHash: meta.hash,
	});

	cfg.lastSync = {
		direction: "in",
		batchHash: meta.hash,
		at: new Date().toISOString(),
		machine: cfg.machine,
	};
	await saveSyncConfig(path, cfg);

	const lines = [
		`pi-sync-mini: pulled ${result.written.length} files from ${meta.machine || "?"} · hash ${meta.hash.slice(0, 16)}…`,
		`written: ${result.written.join(", ")}`,
	];
	if (result.backupDir) lines.push(`previous versions backed up: ${result.backupDir}`);
	for (const w of result.warnings) lines.push(`warning: ${w}`);
	// 0.3.0: print-only — the user runs /reload when ready (consistent with
	// manual settings edits; no in-process state change mid-command).
	lines.push("run /reload to apply the changes");
	ctx.ui.notify(lines.join("\n"), "info");
}

// ── /sync diff ─────────────────────────────────────────────────────────

/**
 * Decrypt retries (review #8): stored obfuscated password first, then prompts
 * (≤3 total). Shared by /sync in (verb "pull") and /sync diff (verb "diff").
 * Returns null when the user cancelled or all attempts failed — the
 * notification is already shown in that case.
 */
async function decryptWithRetry(
	ctx: ExtensionCommandContext,
	cfg: SyncConfig,
	body: Buffer,
	verb: "pull" | "diff",
): Promise<string | null> {
	const attempts: Array<string | undefined> = [];
	if (cfg.passwordObf) attempts.push(deobfuscatePassword(cfg.passwordObf));
	while (attempts.length < 3) attempts.push(undefined);

	for (let i = 0; i < attempts.length; i++) {
		const pw =
			attempts[i] ??
			(await ctx.ui.input(
				`Sync password (${verb}, attempt ${i + 1}/3)`,
				"(typed visibly — no masking in pi v1)",
			));
		if (pw === undefined) {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return null;
		}
		try {
			return await decryptBlob(body, pw);
		} catch (err) {
			if (!(err instanceof DecryptError)) throw err; // shape/S3 errors abort
			ctx.ui.notify(
				`pi-sync-mini: decrypt failed — wrong password or corrupted data (attempt ${i + 1}/3)`,
				"warning",
			);
		}
	}
	ctx.ui.notify(
		`pi-sync-mini: could not decrypt after 3 attempts — ${verb === "pull" ? "nothing written" : "no diff shown"}`,
		"error",
	);
	return null;
}

async function cmdDiff(ctx: ExtensionCommandContext): Promise<void> {
	const cfg = await loadSyncConfig(defaultConfigPath());
	if (!isConfigured(cfg)) {
		ctx.ui.notify("pi-sync-mini: not configured — run /sync auth first", "warning");
		return;
	}

	let files;
	try {
		files = await collectBatch(getAgentDir());
	} catch (err) {
		ctx.ui.notify(`pi-sync-mini: batch error — ${(err as Error).message}`, "error");
		return;
	}
	const localHash = batchHash(files);

	const { meta } = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
	if (!meta) {
		ctx.ui.notify(
			"pi-sync-mini: no remote snapshot — nothing to diff (use /sync out to create one)",
			"warning",
		);
		return;
	}

	const lines = [
		`pi-sync-mini — diff (remote: pushed ${meta.created || "?"} from ${meta.machine || "?"})`,
		`local: ${files.length} files · hash ${localHash.slice(0, 16)}…`,
		`remote: ${meta.filecount} files · hash ${meta.hash.slice(0, 16)}…`,
	];
	if (meta.hash === localHash) {
		// hash equality short-circuit: identical is proven, no GET/decrypt/password
		lines.push("identical — hashes match, no differences (no password needed)");
		ctx.ui.notify(lines.join("\n"), "info");
		return;
	}

	const blobRes = await getObject(s3Settings(cfg), SNAPSHOT_KEY);
	if (!blobRes.body) throw new Error("remote snapshot body missing");
	const plaintext = await decryptWithRetry(ctx, cfg, blobRes.body, "diff");
	if (plaintext === null) return;

	const payload = parsePayload(plaintext);

	// Normalize + verify against the metadata hash — same safety net as
	// /sync in (a push landing mid-diff or a wrong blob aborts, nothing shown).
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
		ctx.ui.notify(
			"pi-sync-mini: payload hash mismatch — remote changed mid-diff or blob is wrong; no diff shown",
			"error",
		);
		return;
	}

	const diff = diffBatches(files, remoteFiles, payload.filtered);
	lines.push(...renderDiff(diff));
	ctx.ui.notify(lines.join("\n"), "info");
}