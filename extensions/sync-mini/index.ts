/**
 * pi-sync-mini — sync pi user configuration across machines via an
 * S3-compatible bucket. See PLAN.md for the full design.
 *
 * Commands (wired across milestones M1–M5):
 *   /sync          → status
 *   /sync auth     → configure endpoint / keys / bucket / prefix / password
 *   /sync in       → pull + decrypt remote snapshot, overwrite local (no deletions)
 *   /sync out      → push encrypted local batch (plain last-write-wins)
 *   /sync forget   → delete local sync config
 */
import { getAgentDir, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { batchHash, collectBatch } from "./batch.ts";

export default function (pi: ExtensionAPI) {
	pi.registerCommand("sync", {
		description:
			"Sync pi configuration via S3-compatible storage (status | auth | in | out | forget)",
		handler: async (args, ctx) => {
			const sub = args.trim().split(/\s+/)[0]?.toLowerCase() ?? "";
			if (sub !== "" && sub !== "status") {
				ctx.ui.notify(
					`pi-sync-mini: /sync ${sub} — later milestone (M1 = local status only)`,
					"warning",
				);
				return;
			}
			try {
				const files = await collectBatch(getAgentDir());
				const hash = batchHash(files);
				const lines = files.map((f) => `  ${f.path}  ${f.size} B`);
				ctx.ui.notify(
					[
						"pi-sync-mini — local config batch (M1; /sync auth arrives in M3)",
						`${files.length} files · batch hash ${hash.slice(0, 16)}…`,
						...lines,
					].join("\n"),
					"info",
				);
			} catch (err) {
				ctx.ui.notify(`pi-sync-mini: batch error — ${(err as Error).message}`, "error");
			}
		},
	});
}