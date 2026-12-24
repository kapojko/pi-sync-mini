/**
 * Fake S3 server harness for integration tests (node:http, in-memory store).
 *
 * Shared by s3-integration.test.ts and diff-e2e.test.ts. The server
 * recomputes the SigV4 signature from the request AS RECEIVED, so tests
 * verify both header presence and signed-vs-sent consistency. No real
 * network is ever touched.
 */
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { signRequest, type S3Settings } from "../extensions/sync-mini/s3.ts";

export const ACCESS_KEY = "testkey";
export const SECRET = "testsecret";

export interface StoredObject {
	body: Buffer;
	meta: Record<string, string>; // x-amz-meta-* header name → value
}

function xmlError(code: string, message: string): string {
	return `<?xml version="1.0"?><Error><Code>${code}</Code><Message>${message}</Message></Error>`;
}

export function makeFakeS3(objects: Map<string, StoredObject>): Server {
	return createServer((req, res) => {
		const url = req.url ?? "/";
		const auth = req.headers["authorization"];

		// 1) Authorization header must be present and well-formed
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

		// 2) Recompute the signature from the request AS RECEIVED
		const headers: Record<string, string> = {};
		for (const h of signedHeaders.split(";")) {
			const v = req.headers[h];
			if (v !== undefined) headers[h] = Array.isArray(v) ? v.join(",") : String(v);
		}
		const chunks: Buffer[] = [];
		req.on("data", (c: Buffer) => chunks.push(c));
		req.on("end", () => {
			const body = Buffer.concat(chunks);
			const expected = signRequest({
				method: req.method ?? "GET",
				path: url, // test keys are plain ASCII: as-sent == raw
				headers,
				bodyHash: headers["x-amz-content-sha256"] ?? "",
				region: "us-east-1",
				service: "s3",
				accessKeyId: ACCESS_KEY,
				secretAccessKey: SECRET,
				amzDate: headers["x-amz-date"] ?? "",
			}).signature;

			if (expected !== sig) {
				res.writeHead(403, { "content-type": "application/xml" });
				res.end(xmlError("SignatureDoesNotMatch", "signature mismatch"));
				return;
			}

			// 3) Object operations against the in-memory store
			if (req.method === "PUT") {
				const meta: Record<string, string> = {};
				for (const [k, v] of Object.entries(req.headers)) {
					if (k.startsWith("x-amz-meta-") && typeof v === "string") meta[k] = v;
				}
				objects.set(url, { body, meta });
				res.writeHead(200);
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
			};
			res.writeHead(200, outHeaders);
			res.end(req.method === "HEAD" ? undefined : obj.body);
		});
	});
}

/** Boot the fake S3 on an ephemeral port; hand the test ready S3Settings. */
export async function withServer(fn: (settings: S3Settings) => Promise<void>): Promise<void> {
	const objects = new Map<string, StoredObject>();
	const server = makeFakeS3(objects);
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