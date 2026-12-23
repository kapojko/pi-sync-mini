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
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

export default function (pi: ExtensionAPI) {
	pi.registerCommand("sync", {
		description:
			"Sync pi configuration via S3-compatible storage (status | auth | in | out | forget)",
		handler: async (args, ctx) => {
			ctx.ui.notify(
				`pi-sync-mini: M0 scaffold — "${args || "status"}" is not implemented yet`,
				"warning",
			);
		},
	});
}