/**
 * Sync views — curated per-file filters for the 0.4.0 batch (PLAN §3/§4).
 *
 * The batch is a fixed set of pi-owned files (settings/auth/keybindings/models).
 * Each file syncs through a "view": the raw content minus volatile and
 * machine-dependent parts, canonicalized (recursively sorted keys, 2-space
 * JSON, trailing newline). Hash, diff, and the payload all operate on views;
 * /sync in merges the remote view into the local REAL file, preserving
 * whatever the view filtered out (keepFilteredParts + deepMerge).
 *
 * Rules — all code, no user config, so both machines apply them identically
 * by construction (a user-managed rule list would itself need syncing):
 *
 * - `*local*` (any file, any depth): an object key containing "local"
 *   (case-insensitive) marks a machine-local entry — excluded from the view.
 * - settings.json ignored keys (top level only): volatile pi-managed fields
 *   (lastChangelogVersion, extensionChangelogVersions) and machine-local
 *   preferences (defaultTools, defaultProvider, defaultModel,
 *   defaultThinkingLevel, radiusIntroShown).
 * - auth.json: only `type: "api_key"` entries sync. OAuth credentials are
 *   machine-bound (refresh rotation invalidates the other machine's session)
 *   — never synced, never hashed, never shown in diff; each machine /login's
 *   itself. Entries without a known type are excluded too (conservative).
 *
 * Pure module (no fs/network). sync.ts's applyPayload consumes
 * keepFilteredParts/deepMerge for the pull-side merge.
 */

/** settings.json top-level keys excluded from sync (volatile + machine-local). */
export const SETTINGS_IGNORED_KEYS = [
	"lastChangelogVersion", // pi-managed, churns on every update
	"extensionChangelogVersions", // pi-managed, churns on extension updates
	"defaultTools", // platform-specific (+powershell is Windows-only)
	"defaultProvider", // endpoint-dependent (llama-swappy-local vs llama-swappy)
	"defaultModel", // chosen in conjunction with the provider — machine-local pair
	"defaultThinkingLevel", // machine-local preference
	"radiusIntroShown", // one-shot UI flag
] as const;

const SETTINGS_IGNORED = new Set<string>(SETTINGS_IGNORED_KEYS);

/** The dumb rule: any object key containing "local" (case-insensitive). */
export function isLocalName(key: string): boolean {
	return key.toLowerCase().includes("local");
}

/** auth.json: only api_key entries sync (OAuth tokens are machine-bound). */
export function isApiKeyEntry(entry: unknown): boolean {
	return (
		typeof entry === "object" &&
		entry !== null &&
		(entry as { type?: unknown }).type === "api_key"
	);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Build ordinary dictionaries while defining keys safely. JSON can contain
 * an own "__proto__" key; assignment would otherwise change the prototype. */
function dictionary(): Record<string, unknown> {
	return {};
}

function setKey(out: Record<string, unknown>, key: string, value: unknown): void {
	Object.defineProperty(out, key, {
		value,
		enumerable: true,
		configurable: true,
		writable: true,
	});
}

/**
 * Is this key stripped by the view rules? `top` = key sits at the document
 * root (settings ignored keys and auth entry-type checks are top-level only;
 * the `*local*` rule applies at every depth).
 */
function isFilteredKey(path: string, key: string, top: boolean, value: unknown): boolean {
	if (isLocalName(key)) return true;
	if (top && path === "settings.json" && SETTINGS_IGNORED.has(key)) return true;
	if (top && path === "auth.json" && !isApiKeyEntry(value)) return true;
	return false;
}

// ── view computation ─────────────────────────────────────────────────────

export interface ViewResult {
	/** Canonical sync-view content (sorted keys, 2-space JSON, trailing \n). */
	content: string;
	/** Dotted paths of keys/entries stripped from the raw content. */
	filtered: string[];
}

/** Recursive key-sort + canonical JSON + trailing newline. Arrays keep order. */
export function canonicalize(value: unknown): string {
	const sortDeep = (v: unknown): unknown => {
		if (Array.isArray(v)) return v.map(sortDeep);
		if (isPlainObject(v)) {
			const out = dictionary();
			for (const k of Object.keys(v).sort()) setKey(out, k, sortDeep(v[k]));
			return out;
		}
		return v;
	};
	return JSON.stringify(sortDeep(value), null, 2) + "\n";
}

/** mode "view": keep unfiltered (recurse). mode "keep": keep ONLY filtered parts. */
function walk(
	path: string,
	value: unknown,
	prefix: string,
	top: boolean,
	mode: "view" | "keep",
	filtered: string[] | null,
): unknown {
	if (Array.isArray(value)) {
		if (mode === "keep") {
			// Probe the view to determine whether this array contains any
			// machine-local material. If it does, preserve the entire array;
			// compacting or merging by index could attach it to the wrong item.
			const probe: string[] = [];
			const viewParts = value.map((v) => walk(path, v, prefix, false, "view", probe));
			return probe.length > 0 || viewParts.some((v) => v === undefined) ? value : undefined;
		}
		const before = filtered?.length ?? 0;
		const mapped = value.map((v) => walk(path, v, prefix, false, "view", filtered));
		const hasFilteredParts =
			(filtered?.length ?? 0) > before || mapped.some((v) => v === undefined);
		// Never serialize an undefined array element as null. Dropping the
		// whole array is safer than losing its ordering or local entries.
		return hasFilteredParts ? undefined : mapped;
	}
	if (isPlainObject(value)) {
		const out = dictionary();
		let dropped = 0;
		for (const [k, v] of Object.entries(value)) {
			const drop = isFilteredKey(path, k, top, v);
			const dotted = prefix ? `${prefix}.${k}` : k;
			if (mode === "view") {
				if (drop) {
					dropped++;
					filtered?.push(dotted);
					continue;
				}
				const walked = walk(path, v, dotted, false, mode, filtered);
				if (walked === undefined) {
					dropped++;
				} else {
					setKey(out, k, walked);
				}
			} else {
				if (drop) {
					// the whole entry is machine-local — keep it verbatim
					setKey(out, k, v);
				} else {
					// recurse: deeper levels may hold filtered (local) parts
					const sub = walk(path, v, dotted, false, mode, filtered);
					if (sub !== undefined) setKey(out, k, sub);
				}
			}
		}
		// view mode: an object emptied BY filtering is dropped (so e.g. a
		// modelOverrides section holding only *local* entries vanishes instead
		// of lingering as {} and causing spurious hash divergence). An object
		// that was empty in the source is user data — kept as {}.
		if (mode === "view" && dropped > 0 && Object.keys(out).length === 0) return undefined;
		return mode === "keep" && Object.keys(out).length === 0 ? undefined : out;
	}
	// primitives: kept by "view"; never a filtered part by themselves
	return mode === "keep" ? undefined : value;
}

/**
 * Compute the sync view for a batch file. Throws on invalid JSON or a
 * non-object root; collectBatch decides whether a pull may repair an optional
 * file or a push must abort.
 */
export function computeView(path: string, raw: string): ViewResult {
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch (err) {
		throw new Error(`${path}: invalid JSON — ${(err as Error).message}`);
	}
	if (!isPlainObject(parsed)) {
		throw new Error(`${path}: root must be a JSON object`);
	}
	const filtered: string[] = [];
	const view = walk(path, parsed, "", true, "view", filtered);
	// a fully-filtered document syncs as an empty-object view (walk returns
	// undefined then; canonicalize(undefined) would yield "undefined\n")
	const safe = typeof view === "object" && view !== null ? view : {};
	return { content: canonicalize(safe), filtered };
}

/**
 * Deep-prune a parsed local file to ONLY the parts the view would strip
 * (ignored/local/non-api-key entries, at any depth) — the material /sync in
 * must preserve when merging the remote view into the local real file.
 * Returns undefined when there is nothing to preserve.
 */
export function keepFilteredParts(path: string, parsed: unknown): unknown {
	return walk(path, parsed, "", true, "keep", null);
}

/**
 * Merge helper for applyPayload: `extra` (local filtered parts) fills keys
 * MISSING in `base` (remote view); objects recurse; on a conflict base
 * (remote) wins — extra should only ever carry filtered material the view
 * never contains, so conflicts are a defense-in-depth case, not the norm.
 */
export function deepMerge(
	base: Record<string, unknown>,
	extra: Record<string, unknown>,
): Record<string, unknown> {
	const out = dictionary();
	for (const [k, v] of Object.entries(base)) setKey(out, k, v);
	for (const [k, v] of Object.entries(extra)) {
		const has = Object.prototype.hasOwnProperty.call(out, k);
		const b = out[k];
		if (isPlainObject(b) && isPlainObject(v)) setKey(out, k, deepMerge(b, v));
		else if (!has) setKey(out, k, v);
	}
	return out;
}