import test from "node:test";
import assert from "node:assert/strict";
import {
	CONNECTION_STRING_PREFIX,
	decodeConnectionString,
	encodeConnectionString,
} from "../extensions/sync-mini/connection.ts";
import { validateSyncConfig, type SyncConfig } from "../extensions/sync-mini/config.ts";

const ID = "123e4567-e89b-42d3-a456-426614174000";

function config(overrides: Record<string, unknown> = {}): SyncConfig {
	return validateSyncConfig({
		endpoint: "https://s3.example.com",
		region: "eu-west-1",
		bucket: "my-bucket",
		configId: ID,
		accessKeyId: "access-key",
		secretAccessKey: "secret-key",
		machine: "test-machine",
		passwordObf: "cGFzc3dvcmQtb2JmdXNjYXRlZA==",
		...overrides,
	});
}

function payload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		endpoint: "https://s3.example.com",
		region: "eu-west-1",
		bucket: "my-bucket",
		configId: ID,
		accessKeyId: "access-key",
		secretAccessKey: "secret-key",
		machine: "test-machine",
		passwordObf: "cGFzc3dvcmQtb2JmdXNjYXRlZA==",
		...overrides,
	};
}

function encodePayload(value: unknown): string {
	return CONNECTION_STRING_PREFIX + Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
}

test("connection string roundtrip includes connection fields, machine, and passwordObf", () => {
	const original = config({ machine: "машина-🔒", secretAccessKey: "секрет-🔑" });
	const encoded = encodeConnectionString(original);
	assert.ok(encoded.startsWith(CONNECTION_STRING_PREFIX));
	assert.match(encoded.slice(CONNECTION_STRING_PREFIX.length), /^[A-Za-z0-9_-]+$/);
	const decoded = decodeConnectionString(encoded);
	assert.equal(decoded.endpoint, original.endpoint);
	assert.equal(decoded.region, original.region);
	assert.equal(decoded.bucket, original.bucket);
	assert.equal(decoded.configId, original.configId);
	assert.equal(decoded.accessKeyId, original.accessKeyId);
	assert.equal(decoded.secretAccessKey, original.secretAccessKey);
	assert.equal(decoded.machine, original.machine);
	assert.equal(decoded.passwordObf, original.passwordObf);
	assert.equal(decoded.lastSync, undefined);
});

test("connection string roundtrip without a saved password", () => {
	const original = config({ passwordObf: undefined });
	const decoded = decodeConnectionString(encodeConnectionString(original));
	assert.equal(decoded.passwordObf, undefined);
	assert.equal(decoded.configId, ID);
});

test("connection string encoding refuses an unconfigured config", () => {
	assert.throws(
		() => encodeConnectionString(config({ endpoint: "" })),
		/unconfigured config/,
	);
});

test("connection string decoder rejects malformed input without echoing secrets", () => {
	const secret = "do-not-echo-this-secret";
	const invalidValues = [
		"not-a-connection-string",
		`${CONNECTION_STRING_PREFIX}***`,
		`${CONNECTION_STRING_PREFIX}A`,
		CONNECTION_STRING_PREFIX + Buffer.from("{not json").toString("base64url"),
		encodePayload(payload({ secretAccessKey: secret, unexpected: secret })),
		encodePayload(payload({ endpoint: "ftp://example.com" })),
	];
	for (const raw of invalidValues) {
		assert.throws(
			() => decodeConnectionString(raw),
			(err: unknown) => {
				const message = (err as Error).message;
				assert.ok(!message.includes(secret), message);
				assert.ok(!message.includes(raw), message);
				return true;
			},
		);
	}
});

test("connection string decoder requires every field and rejects unknown/history fields", () => {
	for (const field of [
		"endpoint",
		"region",
		"bucket",
		"configId",
		"accessKeyId",
		"secretAccessKey",
		"machine",
	]) {
		const value = payload();
		delete value[field];
		assert.throws(() => decodeConnectionString(encodePayload(value)), new RegExp(field));
	}
	assert.throws(
		() => decodeConnectionString(encodePayload(payload({ lastSync: { direction: "in" } }))),
		/unknown field/,
	);
	assert.throws(
		() => decodeConnectionString(encodePayload(payload({ passwordObf: "" }))),
		/passwordObf/,
	);
	assert.throws(
		() => decodeConnectionString(encodePayload(payload({ accessKeyId: 42 }))),
		/accessKeyId/,
	);
});
