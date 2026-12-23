/**
 * Tests for pi-sync-mini.json schema/IO + password obfuscation (config.ts).
 * Run: npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import {
	deobfuscatePassword,
	defaultMachineAlias,
	deleteSyncConfig,
	osName,
	isConfigured,
	loadSyncConfig,
	normalizePrefix,
	obfuscatePassword,
	saveSyncConfig,
	validateSyncConfig,
} from "../extensions/sync-mini/config.ts";

test("password obfuscation roundtrip (ASCII + unicode)", () => {
	for (const pw of ["abc123", "correct horse battery staple", "юзер-пароль-🔒"]) {
		assert.equal(deobfuscatePassword(obfuscatePassword(pw)), pw);
	}
	// obfuscated form is NOT plain base64 of the password
	assert.notEqual(obfuscatePassword("secret"), Buffer.from("secret").toString("base64"));
});

test("validateSyncConfig: defaults + normalization", () => {
	const cfg = validateSyncConfig({
		endpoint: "https://S3.Example.com:443/",
		bucket: "mybucket",
		prefix: "/pi-config/yuryk/",
		accessKeyId: "AK",
		secretAccessKey: "SK",
	});
	assert.equal(cfg.endpoint, "https://s3.example.com"); // default port stripped, host lowered
	assert.equal(cfg.region, "us-east-1"); // default
	assert.equal(cfg.prefix, "pi-config/yuryk"); // slash-trimmed
	assert.equal(cfg.machine, defaultMachineAlias()); // <hostname>_<os> default
	assert.ok(isConfigured(cfg));
});

test("osName: platform → family (windows/macos/linux, default linux)", () => {
	assert.equal(osName("win32"), "windows");
	assert.equal(osName("darwin"), "macos");
	assert.equal(osName("linux"), "linux");
	assert.equal(osName("freebsd"), "linux"); // default branch
});

test("defaultMachineAlias: <hostname>_<os>, never blank", () => {
	const alias = defaultMachineAlias();
	assert.ok(alias.startsWith(hostname() + "_"));
	assert.ok(/_(windows|linux|macos)$/.test(alias));
});

test("validateSyncConfig: empty/partial config → not configured (cleared state)", () => {
	const cfg = validateSyncConfig({ machine: "x" });
	// property asserts BEFORE the guard (!isConfigured narrows SyncConfig to never)
	assert.equal(cfg.region, "us-east-1");
	assert.equal(cfg.machine, "x");
	assert.ok(!isConfigured(cfg));
});

test("validateSyncConfig: rejects bad endpoint / prefix / bucket / types", () => {
	const base = { bucket: "b", prefix: "p", accessKeyId: "a", secretAccessKey: "s" };
	assert.throws(() => validateSyncConfig({ ...base, endpoint: "ftp://x" }), /http\(s\)/);
	assert.throws(
		() => validateSyncConfig({ ...base, endpoint: "https://x.com", prefix: "a/../b" }),
		/prefix segment/,
	);
	assert.throws(
		() => validateSyncConfig({ ...base, endpoint: "https://x.com", bucket: "bad bucket!" }),
		/bucket/,
	);
	assert.throws(
		() => validateSyncConfig({ ...base, endpoint: "https://x.com", accessKeyId: 42 }),
		/must be a string/,
	);
});

test("normalizePrefix: trims slashes, rejects dot segments", () => {
	assert.equal(normalizePrefix("/a/b/"), "a/b");
	assert.equal(normalizePrefix("  x  "), "x");
	assert.equal(normalizePrefix(""), "");
	assert.throws(() => normalizePrefix(".."), /prefix segment/);
	assert.throws(() => normalizePrefix("a/./b"), /prefix segment/);
});

test("load/save/delete roundtrip on a temp path", async () => {
	const dir = await mkdtemp(join(tmpdir(), "pisync-cfg-"));
	try {
		const path = join(dir, "pi-sync-mini.json");
		assert.equal(await loadSyncConfig(path), null); // absent → null

		const cfg = validateSyncConfig({
			endpoint: "https://s3.example.com",
			bucket: "b",
			prefix: "p",
			accessKeyId: "AK",
			secretAccessKey: "SK",
			machine: "testbox",
			passwordObf: obfuscatePassword("pw123"),
			lastSync: { direction: "out", batchHash: "ab".repeat(32), at: "2026-12-24T00:00:00.000Z", machine: "testbox" },
		});
		await saveSyncConfig(path, cfg);

		const loaded = await loadSyncConfig(path);
		assert.ok(loaded);
		assert.equal(loaded.endpoint, "https://s3.example.com");
		assert.equal(loaded.machine, "testbox");
		assert.equal(loaded.passwordObf, obfuscatePassword("pw123"));
		assert.equal(loaded.lastSync?.direction, "out");

		// cleared state: loads fine, isConfigured false, machine kept
		await saveSyncConfig(path, {
			...cfg,
			endpoint: "",
			bucket: "",
			prefix: "",
			accessKeyId: "",
			secretAccessKey: "",
		});
		const cleared = await loadSyncConfig(path);
		assert.ok(cleared);
		assert.equal(cleared.machine, "testbox"); // before the guard (narrowing)
		assert.ok(!isConfigured(cleared));

		await deleteSyncConfig(path);
		assert.equal(await loadSyncConfig(path), null);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});

test("loadSyncConfig: malformed JSON → clear error; malformed lastSync dropped", async () => {
	const dir = await mkdtemp(join(tmpdir(), "pisync-cfg2-"));
	try {
		const path = join(dir, "pi-sync-mini.json");
		await writeFile(path, "{not json", "utf8");
		await assert.rejects(() => loadSyncConfig(path), /not valid JSON/);

		const valid = {
			endpoint: "https://x.com",
			bucket: "b",
			prefix: "p",
			accessKeyId: "a",
			secretAccessKey: "s",
		};
		// object-shaped but bad lastSync fields → dropped silently (history sugar, not config)
		await writeFile(path, JSON.stringify({ ...valid, lastSync: { direction: "sideways", at: 1 } }), "utf8");
		const cfg = await loadSyncConfig(path);
		assert.ok(cfg);
		assert.equal(cfg.lastSync, undefined);

		// non-object lastSync → hard error
		await writeFile(path, JSON.stringify({ ...valid, lastSync: "garbage" }), "utf8");
		await assert.rejects(() => loadSyncConfig(path), /lastSync must be an object/);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
});