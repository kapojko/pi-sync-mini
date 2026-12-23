/**
 * Integration tests: the real fetch wiring against a fake S3 server
 * (node:http). Catches request-assembly bugs that pure-unit tests cannot see
 * — e.g. a signed Authorization header that never gets sent (the "missing
 * signature" 400 against the real provider). The server recomputes the
 * signature from the request AS RECEIVED, so both header presence and
 * signed-vs-sent consistency are verified. Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
	getObject,
	headObject,
	putObject,
	signRequest,
	type S3Settings,
} from "../extensions/sync-mini/s3.ts";

const ACCESS_KEY = "testkey";
const SECRET = "testsecret";

interface StoredObject {
	body: Buffer;
	meta: Record<string, string>; // x-amz-meta-* header name → value
}

function xmlError(code: string, message: string): string {
	return `<?xml version="1.0"?><Error><Code>${code}</Code><Message>${message}</Message></Error>`;
}

function makeFakeS3(objects: Map<string, StoredObject>): Server {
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

async function withServer(fn: (settings: S3Settings) => Promise<void>): Promise<void> {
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

test("integration: put → head → get roundtrip through the real fetch wiring", async () => {
	await withServer(async (settings) => {
		const body = Buffer.from("encrypted-blob-bytes", "utf8");
		const meta = {
			hash: "a".repeat(64),
			created: "2026-12-24T00:00:00.000Z",
			machine: "testbox",
			piver: "1.11.0",
			syncv: "0.1.0",
			filecount: "9",
		};
		await putObject(settings, body, { metadata: meta });

		const head = await headObject(settings);
		assert.equal(head.status, 200);
		assert.ok(head.meta);
		assert.equal(head.meta.hash, meta.hash);
		assert.equal(head.meta.machine, "testbox");
		assert.equal(head.meta.filecount, "9");

		const get = await getObject(settings);
		assert.equal(get.status, 200);
		assert.ok(get.body);
		assert.equal(get.body.toString("utf8"), "encrypted-blob-bytes");
		assert.ok(get.meta);
		assert.equal(get.meta.hash, meta.hash);
	});
});

test("integration: wrong secret → 403 SignatureDoesNotMatch with XML detail", async () => {
	await withServer(async (settings) => {
		const bad = { ...settings, secretAccessKey: "wrong-secret" };
		await assert.rejects(
			() => headObject(bad),
			(err: Error) => {
				assert.match(err.message, /HTTP 403/);
				assert.match(err.message, /SignatureDoesNotMatch/);
				return true;
			},
		);
	});
});

test("integration: missing object → 404, headObject meta null", async () => {
	await withServer(async (settings) => {
		const head = await headObject(settings);
		assert.equal(head.status, 404);
		assert.equal(head.meta, null);
	});
});