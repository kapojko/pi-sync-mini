import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import extension from "../extensions/sync-mini/index.ts";
import { encodeConnectionString } from "../extensions/sync-mini/connection.ts";
import {
	loadSyncConfig,
	obfuscatePassword,
	saveSyncConfig,
	validateSyncConfig,
	type SyncConfig,
} from "../extensions/sync-mini/config.ts";
import { withServer } from "./fake-s3.ts";

const ID = "123e4567-e89b-42d3-a456-426614174000";
const OTHER_ID = "123e4567-e89b-42d3-a456-426614174001";

type AuthHandler = (args: string, ctx: ExtensionCommandContext) => Promise<void>;

function getAuthHandler(): AuthHandler {
	let handler: AuthHandler | undefined;
	const pi = {
		on: () => {},
		registerCommand: (_name: string, command: { handler: AuthHandler }) => {
			handler = command.handler;
		},
	} as unknown as ExtensionAPI;
	extension(pi);
	if (!handler) throw new Error("sync command was not registered");
	return handler;
}

interface Script {
	selects?: Array<string | undefined>;
	inputs?: Array<string | undefined>;
	confirms?: boolean[];
}

function makeContext(script: Script): {
	ctx: ExtensionCommandContext;
	notifications: string[];
	inputCount: () => number;
} {
	const notifications: string[] = [];
	let inputCount = 0;
	const ctx = {
		ui: {
			select: async () => script.selects?.shift(),
			input: async () => {
				inputCount++;
				return script.inputs?.shift();
			},
			confirm: async () => script.confirms?.shift() ?? false,
			notify: (message: string) => notifications.push(message),
		},
	} as unknown as ExtensionCommandContext;
	return { ctx, notifications, inputCount: () => inputCount };
}

async function withTempAgent(fn: (dir: string) => Promise<void>): Promise<void> {
	const dir = await mkdtemp(join(tmpdir(), "pisync-auth-"));
	const previous = process.env.PI_CODING_AGENT_DIR;
	process.env.PI_CODING_AGENT_DIR = dir;
	try {
		await fn(dir);
	} finally {
		if (previous === undefined) delete process.env.PI_CODING_AGENT_DIR;
		else process.env.PI_CODING_AGENT_DIR = previous;
		await rm(dir, { recursive: true, force: true });
	}
}

function configured(overrides: Record<string, unknown> = {}): SyncConfig {
	return validateSyncConfig({
		endpoint: "https://s3.example.com",
		region: "us-east-1",
		bucket: "bucket",
		configId: ID,
		accessKeyId: "access",
		secretAccessKey: "secret",
		machine: "old-machine",
		passwordObf: obfuscatePassword("old-password"),
		...overrides,
	});
}

test("reconfigure: blank text inputs keep every previous text value", async () => {
	await withServer(async (settings) => {
		await withTempAgent(async (dir) => {
			const existing = configured({
				endpoint: settings.endpoint,
				region: settings.region,
				bucket: settings.bucket,
				accessKeyId: settings.accessKeyId,
				secretAccessKey: settings.secretAccessKey,
			});
			const path = join(dir, "pi-sync-mini.json");
			await saveSyncConfig(path, existing);
			const { ctx, notifications } = makeContext({
				selects: ["Reconfigure", "Keep current Config ID", "Keep current"],
				inputs: ["", "", "", "", "", ""],
			});
			await getAuthHandler()("auth", ctx);
			const saved = await loadSyncConfig(path);
			assert.equal(saved?.endpoint, existing.endpoint);
			assert.equal(saved?.region, existing.region);
			assert.equal(saved?.bucket, existing.bucket);
			assert.equal(saved?.accessKeyId, existing.accessKeyId);
			assert.equal(saved?.secretAccessKey, existing.secretAccessKey);
			assert.equal(saved?.machine, existing.machine);
			assert.equal(saved?.passwordObf, existing.passwordObf);
			assert.ok(!notifications.some((message) => message.includes(existing.secretAccessKey)));
		});
	});
});

test("connection string: unconfigured import replaces config and can skip network test", async () => {
	await withTempAgent(async (dir) => {
		const imported = configured({ endpoint: "https://imported.example.com", machine: "new-machine" });
		const raw = encodeConnectionString(imported);
		const { ctx, notifications } = makeContext({
			selects: ["Connection string"],
			inputs: [raw],
			confirms: [false],
		});
		await getAuthHandler()("auth", ctx);
		const saved = await loadSyncConfig(join(dir, "pi-sync-mini.json"));
		assert.equal(saved?.endpoint, imported.endpoint);
		assert.equal(saved?.machine, imported.machine);
		assert.equal(saved?.passwordObf, imported.passwordObf);
		assert.ok(notifications.some((message) => message.includes("test skipped")));
		assert.ok(!notifications.some((message) => message.includes(raw)));
		assert.ok(!notifications.some((message) => message.includes(imported.secretAccessKey)));
	});
});

test("connection string: password-less import keeps password only for same Config ID", async () => {
	await withTempAgent(async (dir) => {
		const existing = configured({ endpoint: "", bucket: "", accessKeyId: "", secretAccessKey: "" });
		const path = join(dir, "pi-sync-mini.json");
		await saveSyncConfig(path, existing);
		const imported = configured({ passwordObf: undefined });
		const { ctx } = makeContext({
			selects: ["Connection string"],
			inputs: [encodeConnectionString(imported)],
			confirms: [false],
		});
		await getAuthHandler()("auth", ctx);
		const saved = await loadSyncConfig(path);
		assert.equal(saved?.configId, ID);
		assert.equal(saved?.passwordObf, existing.passwordObf);
	});
});

test("connection string: changed Config ID without password prompts for a choice", async () => {
	await withTempAgent(async (dir) => {
		const existing = configured({ endpoint: "", bucket: "", accessKeyId: "", secretAccessKey: "" });
		const path = join(dir, "pi-sync-mini.json");
		await saveSyncConfig(path, existing);
		const imported = configured({ configId: OTHER_ID, passwordObf: undefined });
		const { ctx } = makeContext({
			selects: ["Connection string", "Skip — prompt on every sync"],
			inputs: [encodeConnectionString(imported)],
			confirms: [false],
		});
		await getAuthHandler()("auth", ctx);
		const saved = await loadSyncConfig(path);
		assert.equal(saved?.configId, OTHER_ID);
		assert.equal(saved?.passwordObf, undefined);
	});
});

test("connection string: copy requires confirmation and empty input changes nothing", async () => {
	await withTempAgent(async (dir) => {
		const existing = configured();
		const path = join(dir, "pi-sync-mini.json");
		await saveSyncConfig(path, existing);
		const cancelledCopy = makeContext({
			selects: ["Connection string"],
			confirms: [false],
		});
		await getAuthHandler()("auth", cancelledCopy.ctx);
		assert.equal(cancelledCopy.inputCount(), 0);
		assert.equal((await loadSyncConfig(path))?.secretAccessKey, existing.secretAccessKey);

		const empty = makeContext({
			selects: ["Connection string"],
			inputs: [""],
			confirms: [false],
		});
		// Use an unconfigured config to avoid invoking the real clipboard in this test.
		await saveSyncConfig(path, configured({ endpoint: "", bucket: "", accessKeyId: "", secretAccessKey: "" }));
		await getAuthHandler()("auth", empty.ctx);
		assert.equal((await loadSyncConfig(path))?.endpoint, "");
	});
});
