/**
 * Integration tests: the real fetch wiring against a fake S3 server
 * (node:http, harness in fake-s3.ts). Catches request-assembly bugs that
 * pure-unit tests cannot see — e.g. a signed Authorization header that
 * never gets sent (the "missing signature" 400 against the real provider).
 * The server recomputes the signature from the request AS RECEIVED, so both
 * header presence and signed-vs-sent consistency are verified. Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { getObject, headObject, putObject } from "../extensions/sync-mini/s3.ts";
import { withServer } from "./fake-s3.ts";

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
		assert.equal(head.meta.machine, meta.machine);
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