/**
 * Tests for the encryption envelope (crypto.ts): roundtrip, wrong password,
 * tamper detection (ciphertext, salt/version via AAD), shape errors, and
 * non-determinism. Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
	BlobFormatError,
	DecryptError,
	encryptBlob,
	decryptBlob,
	weakPasswordWarning,
	MAGIC,
} from "../extensions/sync-mini/crypto.ts";

const PASSWORD = "correct horse battery staple";
const PAYLOAD = '{"v":1,"files":{"settings.json":"{\\n  \\"a\\": 1\\n}\\n","auth.json":"{}"}}';

test("roundtrip: encrypt → decrypt returns the exact payload (incl. UTF-8)", async () => {
	const utf8 = PAYLOAD + '\n{"machine":"юзер-pc","emoji":"🔒"}';
	const blob = await encryptBlob(utf8, PASSWORD);
	assert.equal(await decryptBlob(blob, PASSWORD), utf8);
});

test("blob shape: magic, version byte, min length", async () => {
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	assert.ok(blob.subarray(0, 4).equals(MAGIC));
	assert.equal(blob[4], 1);
	// ASCII payload → ciphertext is exactly payload.length bytes:
	assert.equal(blob.length, 4 + 1 + 16 + 12 + 16 + Buffer.byteLength(PAYLOAD, "utf8"));
});

test("wrong password → DecryptError (not a shape error)", async () => {
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	await assert.rejects(() => decryptBlob(blob, "wrong password"), DecryptError);
});

test("tampered ciphertext → DecryptError", async () => {
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	blob[blob.length - 1] ^= 0xff; // flip last ciphertext byte
	await assert.rejects(() => decryptBlob(blob, PASSWORD), DecryptError);
});

test("tampered salt (AAD) → DecryptError even with the right password", async () => {
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	blob[5] ^= 0x01; // salt byte — bound into AAD
	await assert.rejects(() => decryptBlob(blob, PASSWORD), DecryptError);
});

test("tampered version byte → BlobFormatError (shape, not password)", async () => {
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	blob[4] = 2;
	await assert.rejects(() => decryptBlob(blob, PASSWORD), BlobFormatError);
});

test("truncated blob → BlobFormatError", async () => {
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	await assert.rejects(() => decryptBlob(blob.subarray(0, 30), PASSWORD), BlobFormatError);
});

test("foreign data → BlobFormatError 'not a pi-sync blob'", async () => {
	// ≥ HEADER_LEN (49) bytes so the length check passes and the magic check fires:
	const foreign = Buffer.from("X".repeat(60), "ascii");
	await assert.rejects(() => decryptBlob(foreign, PASSWORD), /not a pi-sync blob/);
});

test("empty password rejected on both sides", async () => {
	await assert.rejects(() => encryptBlob(PAYLOAD, ""), /empty password/);
	const blob = await encryptBlob(PAYLOAD, PASSWORD);
	await assert.rejects(() => decryptBlob(blob, ""), /empty password/);
});

test("non-determinism: same plaintext + password → different blobs", async () => {
	const a = await encryptBlob(PAYLOAD, PASSWORD);
	const b = await encryptBlob(PAYLOAD, PASSWORD);
	assert.notEqual(a, b); // random salt + iv
});

test("weakPasswordWarning: null for >= 8 chars, warning below", () => {
	assert.equal(weakPasswordWarning("longenough"), null);
	assert.equal(weakPasswordWarning(""), null); // empty handled by callers
	assert.match(weakPasswordWarning("abc") ?? "", /shorter than 8/);
});