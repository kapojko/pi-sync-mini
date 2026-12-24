/** In-memory S3 test harness with independent request-path verification and
 * optional ETag/conditional-write behavior. */
import { createHash, createHmac } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { S3Settings } from "../extensions/sync-mini/s3.ts";

export const ACCESS_KEY = "testkey";
export const SECRET = "testsecret";

export interface StoredObject {
	body: Buffer;
	meta: Record<string, string>;
	etag: string;
}

export interface FakeS3Options {
	/** Simulate a provider that rejects conditional write headers. */
	rejectConditional?: boolean;
}

function xmlError(code: string, message: string): string {
	return `<?xml version="1.0"?><Error><Code>${code}</Code><Message>${message}</Message></Error>`;
}

/** Independent test-only SigV4 verifier. It deliberately does not import the
 * client's signRequest(), so path/signature integration tests can catch a
 * shared implementation bug. */
function independentSignature(opts: {
	method: string;
	url: string;
	headers: Record<string, string>;
	signedHeaders: string;
	bodyHash: string;
	amzDate: string;
}): string | null {
	const names = opts.signedHeaders.split(";");
	if (!names.includes("host") || names.join(";") !== [...names].sort().join(";")) return null;
	const canonicalHeaders = names
		.map((name) => `${name}:${(opts.headers[name] ?? "").trim()}\n`)
		.join("");
	const canonicalRequest =
		`${opts.method}\n${opts.url}\n\n${canonicalHeaders}\n${opts.signedHeaders}\n${opts.bodyHash}`;
	const dateStamp = opts.amzDate.slice(0, 8);
	const scope = `${dateStamp}/us-east-1/s3/aws4_request`;
	const stringToSign = [
		"AWS4-HMAC-SHA256",
		opts.amzDate,
		scope,
		createHash("sha256").update(canonicalRequest, "utf8").digest("hex"),
	].join("\n");
	const hmac = (key: Buffer | string, data: string): Buffer =>
		createHmac("sha256", key).update(data, "utf8").digest();
	const kDate = hmac("AWS4" + SECRET, dateStamp);
	const kRegion = hmac(kDate, "us-east-1");
	const kService = hmac(kRegion, "s3");
	const kSigning = hmac(kService, "aws4_request");
	return createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");
}

export function makeFakeS3(objects: Map<string, StoredObject>, options: FakeS3Options = {}): Server {
	return createServer((req, res) => {
		const url = req.url ?? "/";
		const auth = req.headers["authorization"];
		if (!auth || typeof auth !== "string") {
			res.writeHead(400, { "content-type": "application/xml" });
			res.end(xmlError("InvalidArgument", "missing signature"));
			return;
		}
		const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/([^,]+),SignedHeaders=([^,]+),Signature=([0-9a-f]+)$/.exec(auth);
		if (!m) {
			res.writeHead(400, { "content-type": "application/xml" });
			res.end(xmlError("InvalidArgument", "malformed authorization header"));
			return;
		}
		const [, credId, , signedHeaders, sig] = m;
		if (credId !== ACCESS_KEY) {
			res.writeHead(403, { "content-type": "application/xml" });
			res.end(xmlError("InvalidAccessKeyId", "unknown key"));
			return;
		}
		const headers: Record<string, string> = {};
		for (const h of signedHeaders.split(";")) {
			const v = req.headers[h];
			if (v !== undefined) headers[h] = Array.isArray(v) ? v.join(",") : String(v);
		}
		const chunks: Buffer[] = [];
		req.on("data", (c: Buffer) => chunks.push(c));
		req.on("end", () => {
			const body = Buffer.concat(chunks);
			const actualBodyHash = createHash("sha256").update(body).digest("hex");
			if (headers["x-amz-content-sha256"] !== actualBodyHash) {
				res.writeHead(403, { "content-type": "application/xml" });
				res.end(xmlError("XAmzContentSHA256Mismatch", "payload hash mismatch"));
				return;
			}
			const expected = independentSignature({
				method: req.method ?? "GET",
				// req.url is the exact encoded path received by the server.
				url,
				headers,
				signedHeaders,
				bodyHash: actualBodyHash,
				amzDate: headers["x-amz-date"] ?? "",
			});
			if (expected !== sig) {
				res.writeHead(403, { "content-type": "application/xml" });
				res.end(xmlError("SignatureDoesNotMatch", "signature mismatch"));
				return;
			}

			const ifMatch = req.headers["if-match"];
			const ifNoneMatch = req.headers["if-none-match"];
			if (req.method === "PUT" && (ifMatch || ifNoneMatch) && options.rejectConditional) {
				res.writeHead(501, { "content-type": "application/xml" });
				res.end(xmlError("NotImplemented", "conditional writes are not supported"));
				return;
			}
			if (req.method === "PUT") {
				const existing = objects.get(url);
				if (ifMatch && (!existing || existing.etag !== ifMatch)) {
					res.writeHead(412, { "content-type": "application/xml" });
					res.end(xmlError("PreconditionFailed", "ETag does not match"));
					return;
				}
				if (ifNoneMatch === "*" && existing) {
					res.writeHead(412, { "content-type": "application/xml" });
					res.end(xmlError("PreconditionFailed", "object already exists"));
					return;
				}
				const meta: Record<string, string> = {};
				for (const [k, v] of Object.entries(req.headers)) {
					if (k.startsWith("x-amz-meta-") && typeof v === "string") meta[k] = v;
				}
				const etag = `"${createHash("sha256").update(body).digest("hex")}"`;
				objects.set(url, { body, meta, etag });
				res.writeHead(200, { etag });
				res.end();
				return;
			}
			const obj = objects.get(url);
			if (!obj) {
				res.writeHead(404);
				res.end();
				return;
			}
			const outHeaders: Record<string, string> = {
				...obj.meta,
				"content-type": "application/octet-stream",
				etag: obj.etag,
			};
			res.writeHead(200, outHeaders);
			res.end(req.method === "HEAD" ? undefined : obj.body);
		});
	});
}

export async function withServer(
	fn: (settings: S3Settings) => Promise<void>,
	options: FakeS3Options = {},
): Promise<void> {
	const objects = new Map<string, StoredObject>();
	const server = makeFakeS3(objects, options);
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const port = (server.address() as AddressInfo).port;
	const settings: S3Settings = {
		endpoint: `http://127.0.0.1:${port}`,
		region: "us-east-1",
		bucket: "pi-sync-mini",
		prefix: "yury",
		accessKeyId: ACCESS_KEY,
		secretAccessKey: SECRET,
	};
	try {
		await fn(settings);
	} finally {
		server.close();
	}
}
