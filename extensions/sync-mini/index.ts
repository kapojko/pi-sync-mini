/**
 * pi-sync-mini — sync pi user configuration across machines via S3.
 *
 * A Config ID is a random UUID namespace. The object layout is
 * users/<config-id>/snapshot.enc; plaintext S3 metadata is only a hint. Pull
 * and diff always decrypt and verify the authenticated payload before making
 * a verdict or writing files.
 */
import {
	VERSION,
	copyToClipboard,
	getAgentDir,
	type ExtensionAPI,
	type ExtensionCommandContext,
} from "@earendil-works/pi-coding-agent";
import {
	batchHash,
	collectBatch,
	parsePayload,
	verifyPayload,
	type BatchFile,
	type SyncMetadata,
	type SyncPayload,
} from "./batch.ts";
import { DecryptError, decryptBlob, weakPasswordWarning } from "./crypto.ts";
import { decodeConnectionString, encodeConnectionString } from "./connection.ts";
import { applyPayload, preparePush } from "./sync.ts";
import { diffBatches, renderDiff } from "./diff.ts";
import {
	configPrefix,
	deobfuscatePassword,
	defaultConfigPath,
	defaultMachineAlias,
	deleteSyncConfig,
	generateConfigId,
	isConfigured,
	loadSyncConfig,
	normalizeConfigId,
	obfuscatePassword,
	s3Settings,
	saveSyncConfig,
	validateSyncConfig,
	type SyncConfig,
} from "./config.ts";
import {
	SNAPSHOT_KEY,
	S3Error,
	getObject,
	headObject,
	isConditionalUnsupported,
	isPreconditionFailed,
	putObject,
} from "./s3.ts";

const EXT_VERSION = "0.5.0";

/** Remote metadata hashes already notified this process. */
const notifiedRemoteHashes = new Set<string>();

export default function (pi: ExtensionAPI) {
	pi.on("session_start", async (event, ctx) => {
		if (event.reason !== "startup") return;
		void (async () => {
			try {
				const cfg = await loadSyncConfig(defaultConfigPath());
				if (!isConfigured(cfg)) return;
				const files = await collectBatch(getAgentDir());
				const localHash = batchHash(files);
				const head = await headObject(s3Settings(cfg), SNAPSHOT_KEY, 3000);
				// Metadata is only a startup hint; never claim blob equality from it.
				if (head.status === 404 || !head.meta || head.meta.hash === localHash) return;
				if (notifiedRemoteHashes.has(head.meta.hash)) return;
				notifiedRemoteHashes.add(head.meta.hash);
				ctx.ui.notify(
					`pi-sync-mini: remote metadata differs (pushed ${head.meta.created || "?"} from ${head.meta.machine || "?"}) — run /sync status`,
					"warning",
				);
			} catch {
				// Offline, unconfigured, or invalid remote: silent by design.
			}
		})();
	});

	pi.registerCommand("sync", {
		description:
			"Sync pi configuration via S3-compatible storage (status | auth | in | out | diff)",
		getArgumentCompletions: (prefix: string) => {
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

// ── /sync status ────────────────────────────────────────────────────────

async function cmdStatus(ctx: ExtensionCommandContext): Promise<void> {
	const lines = [`pi-sync-mini — status (ext ${EXT_VERSION}, pi ${VERSION})`];
	let files: BatchFile[];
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

	lines.push(`remote: ${cfg.endpoint} · bucket ${cfg.bucket} · config ${cfg.configId}`);
	try {
		const head = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
		if (head.status === 404) {
			lines.push("remote: no snapshot yet — /sync out to create one");
		} else if (!head.meta) {
			lines.push("remote: ERROR — snapshot exists but metadata is missing or invalid");
		} else if (head.meta.hash === localHash) {
			lines.push(
				`remote: metadata matches local (blob not verified; pushed ${head.meta.created || "?"} from ${head.meta.machine || "?"})`,
			);
		} else {
			lines.push(
				`remote: metadata DIVERGED — pushed ${head.meta.created || "?"} from ${head.meta.machine || "?"}, hash ${head.meta.hash.slice(0, 16)}…, ${head.meta.filecount} files`,
			);
			lines.push("  → /sync in (verify and take remote) or /sync out (push local)");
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

// ── /sync auth ──────────────────────────────────────────────────────────

async function cmdAuth(ctx: ExtensionCommandContext): Promise<void> {
	const path = defaultConfigPath();
	const existing = await loadSyncConfig(path);
	const configuredExisting = isConfigured(existing) ? existing : null;
	const choice = await ctx.ui.select(
		configuredExisting ? "pi-sync-mini is configured" : "pi-sync-mini is not configured",
		configuredExisting
			? [
					"Reconfigure",
					"Change password",
					"Connection string",
					"Clear credentials",
					"Forget (delete config file)",
					"Cancel",
				]
			: ["Configure", "Connection string", "Cancel"],
	);
	if (choice === undefined || choice === "Cancel") {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	if (choice === "Connection string") {
		await cmdConnectionString(ctx, existing, path);
		return;
	}
	if (!configuredExisting) {
		await authWizard(ctx, existing, path);
		return;
	}
	if (choice === "Change password") {
		await changePassword(ctx, configuredExisting, path);
		return;
	}
	if (choice === "Forget (delete config file)") {
		await cmdForget(ctx);
		return;
	}
	if (choice === "Clear credentials") {
		const cleared: SyncConfig = {
			endpoint: "",
			region: configuredExisting.region,
			bucket: "",
			configId: "",
			accessKeyId: "",
			secretAccessKey: "",
			machine: configuredExisting.machine,
		};
		if (configuredExisting.lastSync) cleared.lastSync = configuredExisting.lastSync;
		await saveSyncConfig(path, cleared);
		ctx.ui.notify(
			"pi-sync-mini: credentials cleared (machine + sync history kept; 'Forget' removes the file)",
			"info",
		);
		return;
	}
	await authWizard(ctx, existing, path);
}

async function authWizard(
	ctx: ExtensionCommandContext,
	existing: SyncConfig | null,
	path: string,
): Promise<void> {
	ctx.ui.notify("pi-sync-mini: setup wizard (Escape cancels at any step)", "info");
	const ask = async (
		title: string,
		placeholder: string,
		previous?: string,
	): Promise<string | undefined> => {
		const v = await ctx.ui.input(title, placeholder);
		if (v === undefined) {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return undefined;
		}
		// During reconfiguration, blank text means keep the previous value.
		// Initial setup retains its original defaults/required-field behavior.
		if (existing && v.trim() === "") return previous ?? "";
		return v;
	};

	const endpoint = await ask(
		"S3 endpoint URL",
		existing ? "(empty = keep current)" : "https://s3.example.com",
		existing?.endpoint,
	);
	if (endpoint === undefined) return;
	const region = await ask(
		"Region",
		existing ? "(empty = keep current)" : "us-east-1",
		existing?.region,
	);
	if (region === undefined) return;
	const bucket = await ask(
		"Bucket",
		existing ? "(empty = keep current)" : "",
		existing?.bucket,
	);
	if (bucket === undefined) return;
	const accessKeyId = await ask(
		"Access key ID",
		existing ? "(empty = keep current)" : "",
		existing?.accessKeyId,
	);
	if (accessKeyId === undefined) return;
	const secretAccessKey = await ask(
		"Secret access key",
		existing ? "(empty = keep current)" : "",
		existing?.secretAccessKey,
	);
	if (secretAccessKey === undefined) return;
	const machineDefault = existing?.machine || defaultMachineAlias();
	const machineInput = await ask(
		"Machine alias (empty = keep current/default)",
		existing ? "(empty = keep current)" : machineDefault,
		existing?.machine,
	);
	if (machineInput === undefined) return;
	const machine = machineInput.trim() === "" ? machineDefault : machineInput.trim();

	// Config ID is explicitly tri-state during reconfiguration. In particular,
	// empty text never means "keep current" for this field.
	const idOptions = existing?.configId
		? ["Keep current Config ID", "Enter existing Config ID", "Generate new Config ID"]
		: ["Generate new Config ID", "Enter existing Config ID"];
	const idChoice = await ctx.ui.select("Config ID", idOptions);
	if (idChoice === undefined) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	let configId: string;
	let idChanged: boolean;
	if (idChoice === "Keep current Config ID") {
		if (!existing?.configId) throw new Error("no current Config ID to keep");
		configId = existing.configId;
		idChanged = false;
	} else if (idChoice === "Enter existing Config ID") {
		const entered = await ctx.ui.input(
			"Existing Config ID (UUID)",
			"123e4567-e89b-42d3-a456-426614174000",
		);
		if (entered === undefined) {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return;
		}
		if (entered.trim() === "") {
			throw new Error("Config ID must not be empty; choose Keep current or Generate new");
		}
		configId = normalizeConfigId(entered);
		idChanged = configId !== existing?.configId;
	} else {
		configId = generateConfigId();
		idChanged = true;
	}

	// Changing namespaces requires an explicit password choice; keeping the
	// current password is offered only when the Config ID is unchanged.
	const passwordSelection = await choosePassword(ctx, existing, idChanged);
	if (passwordSelection.cancelled) return;
	const passwordObf = passwordSelection.passwordObf;

	const cfg = validateSyncConfig({
		endpoint,
		region,
		bucket,
		configId,
		accessKeyId,
		secretAccessKey,
		machine,
		...(passwordObf ? { passwordObf } : {}),
		...(existing?.lastSync ? { lastSync: existing.lastSync } : {}),
	});
	await finalizeAuthConfig(ctx, existing, path, cfg, idChanged, true);
}

interface PasswordSelection {
	passwordObf?: string;
	cancelled: boolean;
}

/** Shared password menu for the normal wizard and password-less imports. */
async function choosePassword(
	ctx: ExtensionCommandContext,
	existing: SyncConfig | null,
	idChanged: boolean,
): Promise<PasswordSelection> {
	let passwordObf = existing?.passwordObf;
	const pwOptions: string[] = [];
	if (!idChanged && existing?.passwordObf) pwOptions.push("Keep current");
	pwOptions.push(idChanged ? "Enter password for this Config ID" : "Enter new password");
	pwOptions.push("Skip — prompt on every sync");
	const pwChoice = await ctx.ui.select("Sync password", pwOptions);
	if (pwChoice === undefined) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return { cancelled: true };
	}
	if (pwChoice === "Skip — prompt on every sync") {
		passwordObf = undefined;
	} else if (pwChoice !== "Keep current") {
		const pw = await ctx.ui.input(
			pwChoice === "Enter password for this Config ID" ? "Password for Config ID" : "New password",
			"(typed visibly — no masking in pi v1)",
		);
		if (pw === undefined) {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return { cancelled: true };
		}
		if (pw.length === 0) throw new Error("password must not be empty");
		const weak = weakPasswordWarning(pw);
		if (weak) ctx.ui.notify(`pi-sync-mini: warning — ${weak}`, "warning");
		passwordObf = obfuscatePassword(pw);
	}
	return { passwordObf, cancelled: false };
}

/** Test (when requested), save, and report an auth result without exposing secrets. */
async function finalizeAuthConfig(
	ctx: ExtensionCommandContext,
	existing: SyncConfig | null,
	path: string,
	cfg: SyncConfig,
	idChanged: boolean,
	testRemote: boolean,
): Promise<void> {
	if (idChanged && existing?.configId) {
		ctx.ui.notify(
			`pi-sync-mini: Config ID changed; old remote object ${configPrefix(existing.configId)}/snapshot.enc will be left untouched`,
			"warning",
		);
	}

	let remoteExists: boolean | null = null;
	if (testRemote) {
		try {
			const test = await getObject(s3Settings(cfg), SNAPSHOT_KEY);
			remoteExists = test.status === 200;
			if (remoteExists && !test.meta) {
				ctx.ui.notify(
					"pi-sync-mini: warning — remote snapshot exists but its metadata is missing or invalid",
					"warning",
				);
			}
		} catch (err) {
			if (!(err instanceof S3Error) || err.status !== 403) throw err;
			// Without ListBucket, S3 can use 403 for a missing object. Save with an
			// explicit unverified-remote warning; signature/key errors still abort.
			const ambiguous = /accessdenied|nosuchkey|notfound|object may also be missing/i.test(
				`${err.detail ?? ""} ${err.message}`,
			);
			if (!ambiguous) throw err;
			ctx.ui.notify(
				"pi-sync-mini: warning — remote state is unverified (HTTP 403); check ListBucket/GetObject permissions",
				"warning",
			);
		}
		if (
			!idChanged &&
			remoteExists &&
			existing?.passwordObf &&
			cfg.passwordObf &&
			cfg.passwordObf !== existing.passwordObf
		) {
			ctx.ui.notify(
				"pi-sync-mini: WARNING — password changed while a remote snapshot exists; the remote stays undecryptable until the next /sync out",
				"warning",
			);
		}
	} else {
		ctx.ui.notify("pi-sync-mini: remote state unverified — connection test skipped", "warning");
	}

	await saveSyncConfig(path, cfg);
	ctx.ui.notify(
		`pi-sync-mini: configured — Config ID ${cfg.configId} · ${cfg.endpoint} / ${cfg.bucket} / ${configPrefix(cfg.configId)} (${remoteExists === null ? "remote state unverified" : `connection OK; ${remoteExists ? "remote snapshot exists" : "no remote snapshot yet"}`})`,
		"info",
	);
}

/** Copy the current portable string, then optionally import a replacement. */
async function cmdConnectionString(
	ctx: ExtensionCommandContext,
	existing: SyncConfig | null,
	path: string,
): Promise<void> {
	if (isConfigured(existing)) {
		const copy = await ctx.ui.confirm(
			"Copy connection string to clipboard?",
			"WARNING: the connection string contains S3 credentials and the saved sync password. Base64url obfuscation is not encryption; clipboard/terminal contents may be exposed. Copy it?",
		);
		if (!copy) {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
			return;
		}
		try {
			await copyToClipboard(encodeConnectionString(existing));
			ctx.ui.notify("pi-sync-mini: connection string copied to clipboard", "info");
		} catch {
			// Clipboard failure must not prevent manual import/paste.
			ctx.ui.notify(
				"pi-sync-mini: could not copy to clipboard; you can paste a connection string manually",
				"warning",
			);
		}
	}

	const entered = await ctx.ui.input(
		"Connection string (empty = no change)",
		"(paste a pisync1: string; empty = keep current)",
	);
	if (entered === undefined) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	if (entered.trim() === "") {
		ctx.ui.notify("pi-sync-mini: connection string unchanged", "info");
		return;
	}

	const imported = decodeConnectionString(entered);
	const idChanged = imported.configId !== existing?.configId;
	let passwordObf = imported.passwordObf;
	if (!passwordObf && !idChanged && existing?.passwordObf) {
		// A password-less string keeps the current password only for the same
		// namespace. A changed namespace requires an explicit password choice.
		passwordObf = existing.passwordObf;
	} else if (!passwordObf && idChanged) {
		const selection = await choosePassword(ctx, existing, true);
		if (selection.cancelled) return;
		passwordObf = selection.passwordObf;
	}

	const cfg = validateSyncConfig({
		...imported,
		...(passwordObf ? { passwordObf } : {}),
		...(existing?.lastSync ? { lastSync: existing.lastSync } : {}),
	});
	const testRemote = await ctx.ui.confirm(
		"Test imported S3 connection?",
		`Endpoint: ${cfg.endpoint}\nBucket: ${cfg.bucket}\nConfig ID: ${cfg.configId}\nThis will contact the endpoint using the imported credentials. Test now? If you decline, the config will be saved without a connection test.`,
	);
	await finalizeAuthConfig(ctx, existing, path, cfg, idChanged, testRemote);
}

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
		"pi-sync-mini: password changed — an existing remote snapshot stays undecryptable until the next /sync out",
		"warning",
	);
}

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

// ── /sync out ───────────────────────────────────────────────────────────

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

	// Collect once: this exact array is used for confirmation and encryption.
	const files = await collectBatch(getAgentDir());
	const localHash = batchHash(files);
	const settings = s3Settings(cfg);
	const head = await headObject(settings, SNAPSHOT_KEY);
	const remoteExists = head.status === 200;
	let remoteHash = head.meta?.hash;
	let remoteEtag = head.etag;
	let remoteUnknown = false;

	if (remoteExists) {
		const current = await getObject(settings, SNAPSHOT_KEY);
		if (!current.body) throw new Error("remote changed during push preflight; nothing pushed");
		if (head.meta && current.meta && head.meta.hash !== current.meta.hash) {
			throw new Error("remote changed during push preflight; nothing pushed");
		}
		if (remoteEtag && current.etag && remoteEtag !== current.etag) {
			throw new Error("remote changed during push preflight; nothing pushed");
		}
		if (current.etag) remoteEtag = current.etag;
		try {
			const plaintext = await decryptBlob(current.body, password);
			const payload = parsePayload(plaintext);
			const verified = verifyPayload(payload);
			remoteHash = verified.hash;
		} catch {
			// A wrong password, legacy payload, or corrupt blob is an unknown
			// remote, not permission to overwrite silently.
			remoteUnknown = true;
		}
		if (!remoteUnknown) {
			const expected = current.meta?.hash ?? head.meta?.hash;
			if (expected && remoteHash !== expected) {
				throw new Error("remote metadata does not match its authenticated payload");
			}
		}
	}

	const strongEtag = remoteExists && remoteEtag && !remoteEtag.startsWith("W/") ? remoteEtag : null;
	if (remoteExists && !strongEtag) {
		ctx.ui.notify(
			"pi-sync-mini: warning — provider did not return a strong ETag; push will use last-write-wins",
			"warning",
		);
	}
	const remoteDescription = !remoteExists
		? "no remote snapshot"
		: remoteUnknown
			? "remote exists but could not be verified with the current password"
			: `remote hash ${remoteHash?.slice(0, 16) || "?"}…`;
	const ok = await ctx.ui.confirm(
		remoteUnknown ? "Overwrite unknown remote snapshot?" : "Push local config to S3?",
		`${remoteUnknown ? "WARNING: overwriting destroys the existing snapshot and may make it undecryptable.\n" : ""}` +
			`${remoteDescription}.\n` +
			`${files.length} files · batch hash ${localHash.slice(0, 16)}…\n` +
			`target: ${cfg.endpoint} / ${cfg.bucket} / ${configPrefix(cfg.configId)}`,
	);
	if (!ok) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}

	const prepared = await preparePush({
		agentDir: getAgentDir(),
		files,
		password,
		machine: cfg.machine,
		piver: VERSION,
		syncv: EXT_VERSION,
	});
	try {
		await putObject(settings, prepared.blob, {
			metadata: prepared.metadata,
			ifMatch: remoteExists ? strongEtag ?? undefined : undefined,
			ifNoneMatch: remoteExists ? undefined : "*",
		});
	} catch (err) {
		if (isPreconditionFailed(err)) {
			throw new Error("remote changed since preflight; nothing pushed — rerun /sync status");
		}
		if (!isConditionalUnsupported(err)) throw err;
		ctx.ui.notify(
			"pi-sync-mini: warning — provider does not support conditional writes; retrying with last-write-wins",
			"warning",
		);
		await putObject(settings, prepared.blob, { metadata: prepared.metadata });
	}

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

// ── Verified remote loading shared by pull and diff ─────────────────────

interface VerifiedRemote {
	payloadJson: string;
	payload: SyncPayload;
	files: BatchFile[];
	hash: string;
	meta: SyncMetadata;
}

async function fetchVerifiedRemote(
	ctx: ExtensionCommandContext,
	cfg: SyncConfig,
	expected: { hash: string; etag: string | null },
	verb: "pull" | "diff",
): Promise<VerifiedRemote | null> {
	const settings = s3Settings(cfg);
	const current = await getObject(settings, SNAPSHOT_KEY);
	if (!current.body) throw new Error("remote snapshot body missing or remote changed");
	if (!current.meta) throw new Error("remote snapshot metadata is missing or invalid");
	if (current.meta.hash !== expected.hash) {
		throw new Error("remote changed between HEAD and GET; nothing written");
	}
	if (expected.etag && current.etag && expected.etag !== current.etag) {
		throw new Error("remote changed between HEAD and GET; nothing written");
	}
	const plaintext = await decryptWithRetry(ctx, cfg, current.body, verb);
	if (plaintext === null) return null;
	const payload = parsePayload(plaintext);
	const verified = verifyPayload(payload, expected.hash);
	return {
		payloadJson: plaintext,
		payload,
		files: verified.files,
		hash: verified.hash,
		meta: current.meta,
	};
}

// ── /sync in ────────────────────────────────────────────────────────────

async function cmdSyncIn(ctx: ExtensionCommandContext): Promise<void> {
	const path = defaultConfigPath();
	const cfg = await loadSyncConfig(path);
	if (!isConfigured(cfg)) {
		ctx.ui.notify("pi-sync-mini: not configured — run /sync auth first", "warning");
		return;
	}
	// A malformed optional local file is repairable by the pull; push and diff
	// remain strict so they never silently omit it.
	const files = await collectBatch(getAgentDir(), { skipBrokenOptional: true });
	const localHash = batchHash(files);
	const head = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
	if (head.status === 404) {
		ctx.ui.notify("pi-sync-mini: no remote snapshot — nothing to pull (use /sync out to create one)", "warning");
		return;
	}
	if (!head.meta) throw new Error("remote snapshot exists but metadata is missing or invalid");
	const remote = await fetchVerifiedRemote(
		ctx,
		cfg,
		{ hash: head.meta.hash, etag: head.etag },
		"pull",
	);
	if (remote === null) return;
	if (remote.hash === localHash) {
		ctx.ui.notify("pi-sync-mini: already in sync — authenticated payload verified", "info");
		return;
	}

	const ok = await ctx.ui.confirm(
		"Pull remote config from S3?",
		`Overwrites local files (overwrite-only — no deletions).\n` +
			`remote: pushed ${remote.meta.created || "?"} from ${remote.meta.machine || "?"} · ${remote.meta.filecount} files · hash ${remote.hash.slice(0, 16)}…\n` +
			`local:  ${files.length} files · hash ${localHash.slice(0, 16)}…`,
	);
	if (!ok) {
		ctx.ui.notify("pi-sync-mini: cancelled", "info");
		return;
	}
	// Do not apply a confirmation for a stale local snapshot.
	const currentLocal = await collectBatch(getAgentDir(), { skipBrokenOptional: true });
	if (batchHash(currentLocal) !== localHash) {
		throw new Error("local config changed during pull; nothing written — rerun /sync in");
	}
	const result = await applyPayload({
		agentDir: getAgentDir(),
		payloadJson: remote.payloadJson,
		expectedHash: remote.hash,
	});
	cfg.lastSync = {
		direction: "in",
		batchHash: remote.hash,
		at: new Date().toISOString(),
		machine: remote.meta.machine,
	};
	await saveSyncConfig(path, cfg);
	const lines = [
		`pi-sync-mini: pulled ${result.written.length} files from ${remote.meta.machine || "?"} · hash ${remote.hash.slice(0, 16)}…`,
		`written: ${result.written.join(", ")}`,
	];
	if (result.backupDir) lines.push(`previous versions backed up: ${result.backupDir}`);
	for (const w of result.warnings) lines.push(`warning: ${w}`);
	lines.push("run /reload to apply the changes");
	ctx.ui.notify(lines.join("\n"), "info");
}

// ── /sync diff ──────────────────────────────────────────────────────────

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
			if (!(err instanceof DecryptError)) throw err;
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
	let files: BatchFile[];
	try {
		files = await collectBatch(getAgentDir());
	} catch (err) {
		ctx.ui.notify(`pi-sync-mini: batch error — ${(err as Error).message}`, "error");
		return;
	}
	const localHash = batchHash(files);
	const head = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
	if (head.status === 404) {
		ctx.ui.notify("pi-sync-mini: no remote snapshot — nothing to diff (use /sync out to create one)", "warning");
		return;
	}
	if (!head.meta) throw new Error("remote snapshot exists but metadata is missing or invalid");
	const remote = await fetchVerifiedRemote(
		ctx,
		cfg,
		{ hash: head.meta.hash, etag: head.etag },
		"diff",
	);
	if (remote === null) return;
	const lines = [
		`pi-sync-mini — diff (remote: pushed ${remote.meta.created || "?"} from ${remote.meta.machine || "?"})`,
		`local: ${files.length} files · hash ${localHash.slice(0, 16)}…`,
		`remote: ${remote.files.length} files · hash ${remote.hash.slice(0, 16)}… (authenticated)`,
	];
	if (remote.hash === localHash) {
		lines.push("identical — verified decrypted payload");
		ctx.ui.notify(lines.join("\n"), "info");
		return;
	}
	const remoteFiles: Record<string, string> = Object.create(null) as Record<string, string>;
	for (const f of remote.files) remoteFiles[f.path] = f.content;
	const diff = diffBatches(files, remoteFiles, remote.payload.filtered);
	lines.push(...renderDiff(diff));
	ctx.ui.notify(lines.join("\n"), "info");
}
