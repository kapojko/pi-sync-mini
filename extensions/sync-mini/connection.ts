/**
 * Portable, versioned connection strings for /sync auth.
 *
 * The payload is UTF-8 JSON encoded as unpadded base64url. This is deliberately
 * only obfuscation: anyone with the string can decode the S3 credentials and
 * the saved (already obfuscated) sync password. Callers must treat it as a
 * secret and must not print it in notifications or errors.
 */
import { TextDecoder } from "node:util";
import { isConfigured, validateSyncConfig, type SyncConfig } from "./config.ts";

export const CONNECTION_STRING_PREFIX = "pisync1:";

const MAX_CONNECTION_STRING_LENGTH = 16 * 1024;
const REQUIRED_FIELDS = [
	"endpoint",
	"region",
	"bucket",
	"configId",
	"accessKeyId",
	"secretAccessKey",
	"machine",
] as const;
const ALLOWED_FIELDS = new Set<string>([...REQUIRED_FIELDS, "passwordObf"]);

/** Encode all connection fields, the machine alias, and the saved password obfuscation. */
export function encodeConnectionString(cfg: SyncConfig): string {
	if (!isConfigured(cfg)) {
		throw new Error("cannot create a connection string for an unconfigured config");
	}
	const payload: Record<string, string> = {
		endpoint: cfg.endpoint,
		region: cfg.region,
		bucket: cfg.bucket,
		configId: cfg.configId,
		accessKeyId: cfg.accessKeyId,
		secretAccessKey: cfg.secretAccessKey,
		machine: cfg.machine,
	};
	if (cfg.passwordObf) payload.passwordObf = cfg.passwordObf;
	return CONNECTION_STRING_PREFIX + Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

/**
 * Decode and strictly validate a complete connection string.
 *
 * A connection string is a full replacement, not a partial patch. Unknown
 * fields, missing required fields, malformed base64url/JSON, and invalid config
 * values are rejected before the caller can save anything. Errors intentionally
 * do not echo the input or decoded payload because both can contain secrets.
 */
export function decodeConnectionString(raw: string): SyncConfig {
	const text = raw.trim();
	if (text.length === 0 || text.length > MAX_CONNECTION_STRING_LENGTH) {
		throw new Error("invalid connection string length");
	}
	if (!text.startsWith(CONNECTION_STRING_PREFIX)) {
		throw new Error(`connection string must start with ${CONNECTION_STRING_PREFIX}`);
	}
	const encoded = text.slice(CONNECTION_STRING_PREFIX.length);
	if (!encoded || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
		throw new Error("invalid connection string base64url encoding");
	}

	let parsed: unknown;
	try {
		const bytes = Buffer.from(encoded, "base64url");
		// Buffer's decoder is lenient; require the canonical unpadded form so
		// malformed or non-canonical input is not silently accepted.
		if (bytes.toString("base64url") !== encoded) {
			throw new Error("non-canonical base64url");
		}
		const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
		parsed = JSON.parse(json);
	} catch {
		throw new Error("invalid connection string encoding or JSON");
	}

	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		throw new Error("connection string payload must be an object");
	}
	const object = parsed as Record<string, unknown>;
	for (const key of Object.keys(object)) {
		if (!ALLOWED_FIELDS.has(key)) {
			throw new Error("connection string contains an unknown field");
		}
	}
	for (const field of REQUIRED_FIELDS) {
		const value = object[field];
		if (typeof value !== "string" || value.trim() === "") {
			throw new Error(`connection string field ${field} must be a non-empty string`);
		}
	}
	if (
		object.passwordObf !== undefined &&
		(typeof object.passwordObf !== "string" || object.passwordObf.trim() === "")
	) {
		throw new Error("connection string field passwordObf must be a non-empty string");
	}

	let cfg: SyncConfig;
	try {
		cfg = validateSyncConfig(object);
	} catch {
		// Do not echo parser/validator messages: they can contain user-controlled
		// values, and the encoded payload itself must never be displayed.
		throw new Error("connection string contains invalid configuration values");
	}
	if (!isConfigured(cfg)) {
		throw new Error("connection string is missing required connection fields");
	}
	return cfg;
}
