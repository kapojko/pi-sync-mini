/**
 * pi-sync-mini — sync pi user configuration across machines via an
 * S3-compatible bucket. See PLAN.md for the full design.
 *
 * Commands:
 *   /sync          → status (local batch + remote verdict)
 *   /sync auth     → configure endpoint / keys / bucket / prefix / password
 *   /sync in       → M4: pull + decrypt remote snapshot, overwrite local
 *   /sync out      → M4: push encrypted local batch (plain last-write-wins)
 *   /sync forget   → delete local sync config (remote untouched)
 */
import { hostname } from "node:os";
import {
	VERSION,
	getAgentDir,
	type ExtensionAPI,
	type ExtensionCommandContext,
} from "@earendil-works/pi-coding-agent";
import { batchHash, collectBatch } from "./batch.ts";
import { weakPasswordWarning } from "./crypto.ts";
import {
	defaultConfigPath,
	deleteSyncConfig,
	isConfigured,
	loadSyncConfig,
	obfuscatePassword,
	s3Settings,
	saveSyncConfig,
	validateSyncConfig,
	type SyncConfig,
} from "./config.ts";
import { SNAPSHOT_KEY, headObject } from "./s3.ts";

const EXT_VERSION = "0.1.0";

export default function (pi: ExtensionAPI) {
	pi.registerCommand("sync", {
		description:
			"Sync pi configuration via S3-compatible storage (status | auth | in | out | forget)",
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
					case "forget":
						await cmdForget(ctx);
						break;
					case "in":
					case "out":
						ctx.ui.notify(`pi-sync-mini: /sync ${sub} arrives in milestone M4`, "warning");
						break;
					default:
						ctx.ui.notify(
							`pi-sync-mini: unknown subcommand "${sub}" — use status | auth | in | out | forget`,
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
			"Clear credentials",
			"Cancel",
		]);
		if (choice === undefined || choice === "Cancel") {
			ctx.ui.notify("pi-sync-mini: cancelled", "info");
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
				"pi-sync-mini: credentials cleared (machine + sync history kept; /sync forget removes the file)",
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
	const prefix = await ask("Config name (object prefix in bucket)", existing?.prefix || "");
	if (prefix === undefined) return;
	const accessKeyId = await ask("Access key ID", existing?.accessKeyId || "");
	if (accessKeyId === undefined) return;
	const secretAccessKey = await ask("Secret access key", existing?.secretAccessKey || "");
	if (secretAccessKey === undefined) return;
	const machine = await ask("Machine alias", existing?.machine || hostname());
	if (machine === undefined) return;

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

	// Connection test (PLAN §8): HEAD snapshot.enc — 200/404 = OK; anything
	// else throws S3Error → caught by the command wrapper → config NOT saved.
	const test = await headObject(s3Settings(cfg), SNAPSHOT_KEY);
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

// ── /sync forget ─────────────────────────────────────────────────────────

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
	ctx.ui.notify("pi-sync-mini: config deleted (/sync forget)", "info");
}