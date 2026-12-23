/**
 * Encryption envelope for sync snapshots — PLAN.md §5.
 *
 * Blob layout (binary, application/octet-stream):
 *   "PISM" | u8 version=1 | salt(16) | iv(12) | tag(16) | ciphertext
 *
 * - KDF: scrypt(password, salt, N=32768, r=8, p=1, maxmem=64 MiB) → 32-byte key.
 *   maxmem MUST be explicit (review #1): 128·r·N = exactly 32 MiB = Node's
 *   default maxmem, so defaults throw "memory limit exceeded".
 * - Cipher: AES-256-GCM; header bytes (magic|version|salt|iv) are passed as
 *   AAD, so envelope tampering is detected by the tag (review #13).
 * - Errors are typed: BlobFormatError = shape problem (do NOT blame the
 *   password); DecryptError = wrong password or corrupted ciphertext.
 */
import { createCipheriv, createDecipheriv, randomBytes, scrypt } from "node:crypto";

export const MAGIC = Buffer.from("PISM", "ascii");
export const VERSION = 1;

const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;
const KEY_LEN = 32;

/** AAD = magic(4) + version(1) + salt(16) + iv(12) = 33 bytes. */
const AAD_LEN = MAGIC.length + 1 + SALT_LEN + IV_LEN;
/** Full header = AAD + tag(16) = 49 bytes. */
const HEADER_LEN = AAD_LEN + TAG_LEN;

// PLAN.md §5 — explicit maxmem (review #1).
export const SCRYPT_N = 32768;
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_MAXMEM = 64 * 1024 * 1024;

/** Shape problem (bad magic/version/truncation) — never a password issue. */
export class BlobFormatError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "BlobFormatError";
	}
}

/** Wrong password or corrupted ciphertext (GCM tag mismatch). */
export class DecryptError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "DecryptError";
	}
}

/** Warn (not block) below 8 chars — PLAN.md §5 password policy. */
export function weakPasswordWarning(password: string): string | null {
	if (password.length === 0) return null; // empty is rejected elsewhere
	return password.length < 8 ? "password is shorter than 8 characters" : null;
}

function deriveKey(password: string, salt: Buffer): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		scrypt(
			password,
			salt,
			KEY_LEN,
			{ N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM },
			(err, key) => (err ? reject(err) : resolve(key as Buffer)),
		);
	});
}

/** Encrypt a UTF-8 payload (the serialized batch payload JSON) under password. */
export async function encryptBlob(plaintext: string, password: string): Promise<Buffer> {
	if (password.length === 0) throw new Error("crypto: empty password");
	const salt = randomBytes(SALT_LEN);
	const iv = randomBytes(IV_LEN);
	const key = await deriveKey(password, salt);

	const header = Buffer.concat([MAGIC, Buffer.from([VERSION]), salt, iv]);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	cipher.setAAD(header); // review #13: bind the envelope
	const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
	const tag = cipher.getAuthTag();
	return Buffer.concat([header, tag, ciphertext]);
}

/**
 * Decrypt a blob produced by encryptBlob. Throws BlobFormatError for shape
 * problems, DecryptError for wrong password / corruption. The caller MUST NOT
 * write any files before this resolves.
 */
export async function decryptBlob(blob: Buffer, password: string): Promise<string> {
	if (blob.length < HEADER_LEN) throw new BlobFormatError("truncated blob");
	if (!blob.subarray(0, MAGIC.length).equals(MAGIC)) {
		throw new BlobFormatError("not a pi-sync blob (bad magic)");
	}
	const version = blob[MAGIC.length];
	if (version !== VERSION) throw new BlobFormatError(`unsupported blob version ${version}`);
	if (password.length === 0) throw new Error("crypto: empty password");

	const salt = blob.subarray(MAGIC.length + 1, MAGIC.length + 1 + SALT_LEN);
	const iv = blob.subarray(MAGIC.length + 1 + SALT_LEN, AAD_LEN);
	const tag = blob.subarray(AAD_LEN, HEADER_LEN);
	const ciphertext = blob.subarray(HEADER_LEN);
	const header = blob.subarray(0, AAD_LEN);

	const key = await deriveKey(password, salt);
	const decipher = createDecipheriv("aes-256-gcm", key, iv);
	decipher.setAAD(header);
	decipher.setAuthTag(tag);

	let plaintext: Buffer;
	try {
		plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
	} catch {
		throw new DecryptError("decrypt failed — wrong password or corrupted data");
	}
	return plaintext.toString("utf8");
}