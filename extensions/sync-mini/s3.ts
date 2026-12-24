/**
 * Minimal S3 client: pure Node SigV4 signing + HEAD/GET/PUT via fetch — PLAN.md §6.
 *
 * - Path-style addressing (/{bucket}/{key}) — TaskTool forcePathStyle convention
 *   for custom endpoints.
 * - RFC 3986 URI encoding per AWS docs (space → %20, uppercase hex, slashes
 *   preserved in object paths). No path normalization (S3 requirement).
 * - Signed headers: host, x-amz-date, x-amz-content-sha256 (+ content-type when
 *   one is sent). x-amz-content-sha256 always sent (some providers require it).
 * - AbortSignal.timeout = total per-op timeout; NO retries in v1 (PLAN §6).
 * - Redirects are NOT followed — signed requests never reach other hosts.
 * - 403 is ambiguous on real S3 (missing object without ListBucket rights):
 *   callers get the status and decide; 404 = "no remote snapshot".
 */
import { createHash, createHmac } from "node:crypto";
import { parseMetadata } from "./batch.ts";

/** The single object under the Config ID prefix (PLAN §6, decision #7). */
export const SNAPSHOT_KEY = "snapshot.enc";

const EMPTY_SHA256 = createHash("sha256").update(Buffer.alloc(0)).digest("hex");

export class S3Error extends Error {
	/** HTTP status, or 0 for network/timeout failures. */
	readonly status: number;
	/** Provider XML detail, when available. */
	readonly detail: string | null;
	constructor(message: string, status: number, detail: string | null = null) {
		super(message);
		this.name = "S3Error";
		this.status = status;
		this.detail = detail;
	}
}

export interface S3Settings {
	/** Normalized origin, e.g. https://s3.example.com (no trailing slash/port junk). */
	endpoint: string;
	region: string;
	bucket: string;
	/** Internal object prefix; production configs use users/<config-id>. */
	prefix: string;
	accessKeyId: string;
	secretAccessKey: string;
}

// ── SigV4 (pure; tested against AWS official vectors) ────────────────────

/**
 * UriEncode per the AWS docs: byte-wise; unreserved A-Za-z0-9-._~ pass
 * through; everything else percent-encoded with uppercase hex; space → %20;
 * "/" preserved unless encodeSlash (object-key slashes stay raw).
 */
export function uriEncode(input: string, encodeSlash = false): string {
	let out = "";
	for (const b of Buffer.from(input, "utf8")) {
		if (
			(b >= 0x41 && b <= 0x5a) || // A-Z
			(b >= 0x61 && b <= 0x7a) || // a-z
			(b >= 0x30 && b <= 0x39) || // 0-9
			b === 0x5f || // _
			b === 0x2d || // -
			b === 0x2e || // .
			b === 0x7e // ~
		) {
			out += String.fromCharCode(b);
		} else if (b === 0x2f && !encodeSlash) {
			out += "/";
		} else {
			out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
		}
	}
	return out;
}

export interface SigV4Params {
	method: string; // GET | PUT | HEAD | ...
	/** Raw absolute path (slashes preserved; never normalized — S3 rule). */
	path: string;
	/** Already encoded canonical path, for callers that build the URL path first. */
	canonicalUri?: string;
	/** Header name → value; names are lowercased internally; host required. */
	headers: Record<string, string>;
	/** Hex sha256 of the payload (or UNSIGNED-PAYLOAD). */
	bodyHash: string;
	region: string;
	service: string; // "s3" — or "service" for the AWS generic test suite
	accessKeyId: string;
	secretAccessKey: string;
	/** 20150830T123600Z */
	amzDate: string;
}

function hmac(key: Buffer | string, data: string): Buffer {
	return createHmac("sha256", key).update(data, "utf8").digest();
}

/**
 * Sign a request. Canonical query string is always empty (pi-sync-mini never
 * uses query params). Returns intermediate values too, so tests can assert
 * the canonical request / string to sign against AWS-published examples.
 */
export function signRequest(p: SigV4Params): {
	authorization: string;
	signature: string;
	canonicalRequest: string;
	stringToSign: string;
} {
	const headers: Record<string, string> = {};
	for (const [k, v] of Object.entries(p.headers)) headers[k.toLowerCase()] = String(v).trim();
	const names = Object.keys(headers).sort();
	if (!names.includes("host")) throw new Error("sigv4: host header required");

	const canonicalUri = p.canonicalUri ?? uriEncode(p.path, false);
	// Each header line ends with \n; the format then adds one more \n before
	// SignedHeaders (the blank line in AWS examples).
	const canonicalHeaders = names.map((n) => `${n}:${headers[n]}\n`).join("");
	const signedHeaders = names.join(";");
	const canonicalRequest =
		`${p.method}\n${canonicalUri}\n\n${canonicalHeaders}\n${signedHeaders}\n${p.bodyHash}`;

	const dateStamp = p.amzDate.slice(0, 8);
	const scope = `${dateStamp}/${p.region}/${p.service}/aws4_request`;
	const stringToSign = [
		"AWS4-HMAC-SHA256",
		p.amzDate,
		scope,
		createHash("sha256").update(canonicalRequest, "utf8").digest("hex"),
	].join("\n");

	const kDate = hmac("AWS4" + p.secretAccessKey, dateStamp);
	const kRegion = hmac(kDate, p.region);
	const kService = hmac(kRegion, p.service);
	const kSigning = hmac(kService, "aws4_request");
	const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

	// AWS format: no space after the commas (matches published examples exactly).
	const authorization =
		`AWS4-HMAC-SHA256 Credential=${p.accessKeyId}/${scope},` +
		`SignedHeaders=${signedHeaders},Signature=${signature}`;
	return { authorization, signature, canonicalRequest, stringToSign };
}

// ── Endpoint / path helpers ──────────────────────────────────────────────

/**
 * Normalize an endpoint to an origin: http(s) only, no path, default ports
 * stripped (so the signed `host` matches what undici sends). Throws otherwise.
 */
export function normalizeEndpoint(raw: string): string {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		throw new Error(`invalid endpoint URL: ${raw}`);
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") {
		throw new Error("endpoint must be http(s)");
	}
	const hostname = url.hostname.toLowerCase();
	const loopback =
		hostname === "localhost" ||
		hostname === "::1" ||
		hostname === "[::1]" ||
		/^127\./.test(hostname);
	if (url.protocol === "http:" && !loopback) {
		throw new Error("endpoint must use HTTPS (HTTP is allowed only for loopback development)");
	}
	if (url.pathname !== "/" && url.pathname !== "") {
		throw new Error("endpoint must not include a path (origin only)");
	}
	if (
		(url.protocol === "https:" && url.port === "443") ||
		(url.protocol === "http:" && url.port === "80")
	) {
		url.port = "";
	}
	return url.origin;
}

/** Path-style object path: /{bucket}/{prefix segs}/{name}, each segment encoded. */
export function objectPath(bucket: string, prefix: string, name: string): string {
	const segs = [
		bucket,
		...prefix.split("/").filter((s) => s.length > 0),
		...name.split("/").filter((s) => s.length > 0),
	].map((s) => uriEncode(s, true));
	return "/" + segs.join("/");
}

function toAmzDate(now: Date): string {
	return now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

/**
 * Extract `<Code>`/`<Message>` from an S3 XML error body (regex, no deps).
 * S3-compatible providers put the real explanation there (e.g.
 * "InvalidRequestException: The region you specified is not valid") —
 * surfacing it turns bare "HTTP 400" into something actionable.
 */
export function parseS3ErrorBody(body: Buffer | null): string | null {
	if (!body || body.length === 0) return null;
	const text = body.toString("utf8");
	const code = /<Code>([\s\S]*?)<\/Code>/.exec(text)?.[1]?.trim();
	const message = /<Message>([\s\S]*?)<\/Message>/.exec(text)?.[1]?.trim();
	if (!code && !message) return null;
	return [code, message].filter(Boolean).join(": ");
}

// ── Request layer ────────────────────────────────────────────────────────

export interface S3Response {
	status: number;
	/** Lowercase header names. */
	headers: Record<string, string>;
	body: Buffer | null;
}

export async function s3Request(
	s: S3Settings,
	method: "HEAD" | "GET" | "PUT",
	key: string,
	opts: {
		body?: Buffer;
		contentType?: string;
		/** Bare metadata keys ("hash", …) — sent + signed as x-amz-meta-*. */
		metadata?: Record<string, string>;
		/** Conditional write headers; both are included in the signature. */
		ifMatch?: string;
		ifNoneMatch?: string;
		timeoutMs?: number;
	} = {},
): Promise<S3Response> {
	const url = new URL(normalizeEndpoint(s.endpoint));
	const path = objectPath(s.bucket, s.prefix, key);
	const bodyHash = opts.body
		? createHash("sha256").update(opts.body).digest("hex")
		: EMPTY_SHA256;
	const amzDate = toAmzDate(new Date());

	const signHeaders: Record<string, string> = {
		host: url.host,
		"x-amz-content-sha256": bodyHash,
		"x-amz-date": amzDate,
	};
	if (opts.contentType) signHeaders["content-type"] = opts.contentType;
	if (opts.ifMatch) signHeaders["if-match"] = opts.ifMatch;
	if (opts.ifNoneMatch) signHeaders["if-none-match"] = opts.ifNoneMatch;
	// all x-amz-* headers must be signed (AWS rule)
	if (opts.metadata) {
		for (const [k, v] of Object.entries(opts.metadata)) {
			signHeaders["x-amz-meta-" + k.toLowerCase()] = v;
		}
	}

	const { authorization } = signRequest({
		method,
		path,
		canonicalUri: path,
		headers: signHeaders,
		bodyHash,
		region: s.region,
		service: "s3",
		accessKeyId: s.accessKeyId,
		secretAccessKey: s.secretAccessKey,
		amzDate,
	});

	// `host` is NOT set here — undici derives it from the URL; endpoint
	// normalization guarantees the signed value matches what is sent.
	// `authorization` MUST be sent — it is the signature we just computed.
	const fetchHeaders: Record<string, string> = {
		"authorization": authorization,
		"x-amz-content-sha256": bodyHash,
		"x-amz-date": amzDate,
	};
	if (opts.contentType) fetchHeaders["content-type"] = opts.contentType;
	if (opts.ifMatch) fetchHeaders["if-match"] = opts.ifMatch;
	if (opts.ifNoneMatch) fetchHeaders["if-none-match"] = opts.ifNoneMatch;
	if (opts.metadata) {
		for (const [k, v] of Object.entries(opts.metadata)) {
			fetchHeaders["x-amz-meta-" + k.toLowerCase()] = v;
		}
	}

	let res: Response;
	try {
		res = await fetch(url.origin + path, {
			method,
			headers: fetchHeaders,
			// new Uint8Array(...) yields Uint8Array<ArrayBuffer>, which the current
			// @types/node BodyInit accepts (Buffer itself is not in the union);
			// payload is tiny, the copy is negligible
			body: opts.body ? new Uint8Array(opts.body) : undefined,
			signal: AbortSignal.timeout(opts.timeoutMs ?? 5000),
			redirect: "manual", // signed requests never reach other hosts
		});
	} catch (err) {
		throw new S3Error(`network/timeout: ${(err as Error).message}`, 0);
	}

	const headers: Record<string, string> = {};
	res.headers.forEach((v, k) => {
		headers[k.toLowerCase()] = v;
	});

	if (res.status >= 300 && res.status < 400) {
		throw new S3Error(`redirect (${res.status}) — check endpoint (redirects not followed)`, res.status);
	}

	// Read the body when present (GET/PUT). HEAD responses carry NO body by
	// HTTP spec — so HEAD errors are diagnostic-free without the retry below.
	let body: Buffer | null =
		method === "HEAD" || res.status === 404 ? null : Buffer.from(await res.arrayBuffer());

	if (res.status >= 400 && res.status !== 404) {
		if (method === "HEAD") {
			// Retry as GET purely to fetch the provider's XML error body. The GET
			// path never re-enters this branch (method !== "HEAD") — no recursion.
			// If the GET itself fails, its error (already carrying the XML detail)
			// propagates — more informative than the bare HEAD status.
			const diag = await s3Request(s, "GET", key, { ...opts, body: undefined });
			body = diag.body;
		}
		const detail = parseS3ErrorBody(body);
		const where = ` (path: ${path})`;
		if (res.status === 403) {
			// review #12: real S3 answers 403 (not 404) for a missing object when
			// credentials lack s3:ListBucket — the XML body (when readable) helps.
			throw new S3Error(
				`access denied (HTTP 403)${
					detail ? ` — ${detail}` : " — check key/secret/permissions (object may also be missing)"
				}${where}`,
				403,
				detail,
			);
		}
		throw new S3Error(
			`S3 ${method} failed: HTTP ${res.status}${detail ? ` — ${detail}` : ""}${where}`,
			res.status,
			detail,
		);
	}

	return { status: res.status, headers, body };
}

/** HEAD snapshot.enc → status, metadata hint, and ETag for conditional writes. */
export async function headObject(
	s: S3Settings,
	key: string = SNAPSHOT_KEY,
	timeoutMs?: number,
): Promise<{ status: number; meta: ReturnType<typeof parseMetadata>; etag: string | null }> {
	const { status, headers } = await s3Request(s, "HEAD", key, { timeoutMs });
	return { status, meta: status === 200 ? parseMetadata(headers) : null, etag: headers.etag ?? null };
}

/** GET snapshot.enc → status, body, metadata hint, and ETag. */
export async function getObject(
	s: S3Settings,
	key: string = SNAPSHOT_KEY,
	timeoutMs?: number,
): Promise<{
	status: number;
	body: Buffer | null;
	meta: ReturnType<typeof parseMetadata>;
	etag: string | null;
}> {
	const { status, headers, body } = await s3Request(s, "GET", key, { timeoutMs });
	return {
		status,
		body,
		meta: status === 200 ? parseMetadata(headers) : null,
		etag: headers.etag ?? null,
	};
}

/** PUT body as application/octet-stream, optionally with metadata and
 * signed If-Match/If-None-Match conditions. */
export async function putObject(
	s: S3Settings,
	body: Buffer,
	opts: {
		key?: string;
		metadata?: Record<string, string>;
		ifMatch?: string;
		ifNoneMatch?: string;
		timeoutMs?: number;
	} = {},
): Promise<void> {
	await s3Request(s, "PUT", opts.key ?? SNAPSHOT_KEY, {
		body,
		contentType: "application/octet-stream",
		metadata: opts.metadata,
		ifMatch: opts.ifMatch,
		ifNoneMatch: opts.ifNoneMatch,
		timeoutMs: opts.timeoutMs,
	});
}

/** True only for responses that indicate conditional headers are unsupported,
 * not for a failed precondition (which must never trigger an unconditional PUT). */
export function isConditionalUnsupported(err: unknown): boolean {
	if (!(err instanceof S3Error)) return false;
	if (err.status === 501 || err.status === 405) return true;
	return (
		err.status === 400 &&
		/if-match|if-none-match|not implemented|not supported/i.test(err.detail ?? "")
	);
}

export function isPreconditionFailed(err: unknown): boolean {
	return err instanceof S3Error && err.status === 412;
}