/**
 * pi-sync-mini.json schema + IO + password obfuscation — PLAN.md §5, §7.
 *
 * The config path is a parameter everywhere (tests use temp dirs); production
 * callers use defaultConfigPath() (agent dir via getAgentDir()).
 *
 * Obfuscation is NOT encryption (PLAN §5): base64(XOR(pw, key)) protects
 * against casual peeking only; the real protection is the file living in the
 * user's home dir with mode 0600.
 */
import { readFile, mkdir, rm, open, rename, chmod } from "node:fs/promises";
import { dirname, join } from "node:path";
import { hostname } from "node:os";
import { randomUUID } from "node:crypto";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import { normalizeEndpoint, type S3Settings } from "./s3.ts";

export interface LastSync {
	direction: "in" | "out";
	batchHash: string;
	at: string;
	machine: string;
}

export interface SyncConfig {
	/** Empty strings = "cleared"/unconfigured (isConfigured decides). */
	endpoint: string;
	region: string;
	bucket: string;
	/** Random UUID namespace shared by machines belonging to one config. */
	configId: string;
	accessKeyId: string;
	secretAccessKey: string;
	/** base64(XOR(pw, key)); undefined = prompt on every /sync in|out. */
	passwordObf?: string;
	machine: string;
	lastSync?: LastSync;
}

export function defaultConfigPath(): string {
	return join(getAgentDir(), "pi-sync-mini.json");
}

const CONFIG_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Generate an unguessable, URL-safe namespace identifier. */
export function generateConfigId(): string {
	return randomUUID();
}

/** Accept a bare UUID, normalize its case, and reject legacy free-form names. */
export function normalizeConfigId(raw: string): string {
	const id = raw.trim().toLowerCase();
	if (!CONFIG_ID_RE.test(id)) {
		throw new Error("Config ID must be a UUID (for example, 123e4567-e89b-42d3-a456-426614174000)");
	}
	return id;
}

/** Object prefix for a Config ID. The users/ component reserves the namespace. */
export function configPrefix(configId: string): string {
	return `users/${normalizeConfigId(configId)}`;
}

// ── Password obfuscation (PLAN §5 — honest limitation documented) ────────

const OBF_KEY = "pi-sync-mini-v1";

function xorStr(data: string, key: string): string {
	let out = "";
	for (let i = 0; i < data.length; i++) {
		out += String.fromCharCode(data.charCodeAt(i) ^ key.charCodeAt(i % key.length));
	}
	return out;
}

export function obfuscatePassword(password: string): string {
	return Buffer.from(xorStr(password, OBF_KEY), "utf8").toString("base64");
}

export function deobfuscatePassword(obf: string): string {
	return xorStr(Buffer.from(obf, "base64").toString("utf8"), OBF_KEY);
}

// ── Validation ───────────────────────────────────────────────────────────

/** OS family for machine aliases: win32→windows, darwin→macos, else linux. */
export function osName(platform: string): string {
	switch (platform) {
		case "win32":
			return "windows";
		case "darwin":
			return "macos";
		default:
			return "linux";
	}
}

/** Default machine alias: `<hostname>_<os>` (e.g. ACER-NITRO5-JK_windows). */
export function defaultMachineAlias(): string {
	return `${hostname()}_${osName(process.platform)}`;
}

/**
 * Validate + normalize a parsed config object. Lenient about MISSING fields
 * (they become "" → isConfigured false — that's the "cleared" state); strict
 * about wrong types and malformed values.
 */
export function validateSyncConfig(raw: unknown): SyncConfig {
	if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
		throw new Error("config is not an object");
	}
	const o = raw as Record<string, unknown>;
	const str = (key: string): string => {
		const v = o[key];
		if (v === undefined || v === null) return "";
		if (typeof v !== "string") throw new Error(`config field ${key} must be a string`);
		return v.trim();
	};

	const endpointRaw = str("endpoint");
	const endpoint = endpointRaw ? normalizeEndpoint(endpointRaw) : "";
	const bucket = str("bucket");
	if (bucket && !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(bucket)) {
		throw new Error(`invalid bucket name: ${bucket}`);
	}
	const configIdRaw = str("configId");
	const configId = configIdRaw ? normalizeConfigId(configIdRaw) : "";
	const accessKeyId = str("accessKeyId");
	const secretAccessKey = str("secretAccessKey");
	const region = str("region") || "us-east-1";
	const machine = str("machine") || defaultMachineAlias();

	const cfg: SyncConfig = {
		endpoint,
		region,
		bucket,
		configId,
		accessKeyId,
		secretAccessKey,
		machine,
	};
	const passwordObf = str("passwordObf");
	if (passwordObf) cfg.passwordObf = passwordObf;

	const ls = o.lastSync;
	if (ls !== undefined && ls !== null) {
		if (typeof ls !== "object" || Array.isArray(ls)) {
			throw new Error("config field lastSync must be an object");
		}
		const l = ls as Record<string, unknown>;
		// Malformed lastSync is dropped silently — it's history sugar, not config.
		if (
			(l.direction === "in" || l.direction === "out") &&
			typeof l.batchHash === "string" &&
			typeof l.at === "string" &&
			typeof l.machine === "string"
		) {
			cfg.lastSync = {
				direction: l.direction,
				batchHash: l.batchHash,
				at: l.at,
				machine: l.machine,
			};
		}
	}
	return cfg;
}

/** True when all five connection fields are present (cleared config → false). */
export function isConfigured(c: SyncConfig | null): c is SyncConfig {
	return (
		!!c && !!c.endpoint && !!c.bucket && !!c.configId && !!c.accessKeyId && !!c.secretAccessKey
	);
}

export function s3Settings(c: SyncConfig): S3Settings {
	return {
		endpoint: c.endpoint,
		region: c.region,
		bucket: c.bucket,
		prefix: configPrefix(c.configId),
		accessKeyId: c.accessKeyId,
		secretAccessKey: c.secretAccessKey,
	};
}

// ── IO ───────────────────────────────────────────────────────────────────

/** null when the file is absent; throws on unreadable/invalid JSON/schema. */
export async function loadSyncConfig(path: string): Promise<SyncConfig | null> {
	let raw: string;
	try {
		raw = await readFile(path, "utf8");
	} catch (err) {
		if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
		throw new Error(`cannot read ${path}: ${(err as Error).message}`);
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch (err) {
		throw new Error(`${path} is not valid JSON: ${(err as Error).message}`);
	}
	return validateSyncConfig(parsed);
}

/**
 * Atomically replace the config. The temporary file is created exclusively
 * with mode 0600 and is also chmod'ed on POSIX, so pre-existing broad modes
 * cannot survive a rewrite. Windows relies on its ACLs.
 */
export async function saveSyncConfig(path: string, cfg: SyncConfig): Promise<void> {
	await mkdir(dirname(path), { recursive: true });
	const tmp = `${path}.${randomUUID()}.pisync-tmp`;
	try {
		const handle = await open(tmp, "wx", 0o600);
		try {
			await handle.writeFile(JSON.stringify(cfg, null, "\t") + "\n", "utf8");
			await handle.sync();
		} finally {
			await handle.close();
		}
		if (process.platform !== "win32") await chmod(tmp, 0o600);
		await rename(tmp, path);
	} catch (err) {
		await rm(tmp, { force: true }).catch(() => {});
		throw err;
	}
}

export async function deleteSyncConfig(path: string): Promise<void> {
	await rm(path, { force: true });
}