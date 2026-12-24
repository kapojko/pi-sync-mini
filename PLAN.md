# pi-sync-mini — Plan

Sync pi user configuration across machines (Windows ↔ Linux) via an S3-compatible
bucket. Encrypted snapshot with slim plaintext S3 metadata, hash-based divergence detection,
slash-command driven. Pure Node, zero runtime dependencies — same philosophy as the
other `pi-*-mini` extensions.

Status: **0.3.0 implemented** — curated 4-file scope with per-file sync views,
merge-on-pull, print-only reload (98 tests green). `/sync diff` shipped in
0.2.0. M6 release (real bucket + second machine) pending. Decisions locked
2026-12-23; scope redesign locked same day.

---

## 1. Locked decisions

| # | Decision | Choice |
|---|----------|--------|
| 1 | Storage backend | Custom S3-compatible provider (same as TaskTool app); endpoint/region/bucket configurable |
| 2 | S3 client | Pure Node SigV4 (built-in `crypto` + `fetch`), no aws-sdk, no rclone |
| 3 | Batch scope | **0.3.0: curated 4-file set** — `settings.json`, `models.json`, `auth.json`, `keybindings.json`; each synced through a per-file **sync view** (§3.5). The v1 wildcard scope (§3.2) is superseded |
| 4 | Extension configs | **Not synced (0.3.0 design decision)**: a sync tool must not know plugins' configs, and a user whitelist would itself need syncing. Machine-local entries within synced files follow the `*local*` naming rule (§3.5) |
| 5 | Password | Stored **obfuscated** in `pi-sync-mini.json` (honest limitation documented); can be re-set/cleared via `/sync auth` |
| 6 | Startup | Silent remote check at `session_start`: HEAD snapshot metadata, compare hashes, notify only on divergence; skipped quietly when unconfigured/offline |
| 7 | Object layout | **Single object** `snapshot.enc` + slim `x-amz-meta-*` metadata (atomic, TaskTool parity, proven with our provider); optional `manifest.json` sidecar deferred (§6) |
| 8 | OAuth (0.3.0) | **Never synced** — not in views, not hashed, not diffed; each machine `/login`s itself. Removes refresh-token rotation churn entirely |
| 9 | Pull semantics (0.3.0) | **Merge, not replace**: remote views win on shared keys; local parts filtered out by views (ignored settings keys, `*local*` entries, OAuth, local-only api keys) are preserved verbatim. Broken local `settings.json` aborts before any write; broken optional files replaced + warned |
| 10 | Reload after pull (0.3.0) | **Print-only**: `/sync in` prints "run `/reload`" instead of calling `ctx.reload()` — simpler and more robust; a mid-session reload would clobber unsaved editor state |
| 11 | Payload scope (0.3.0) | **Strict v2**: v1 snapshots rejected with a "re-push" message; no compatibility layer (the user's old remote object is overwritten by the first push) |

Addressing convention (matches `TaskTool/src/main/S3SyncService.ts`):
custom endpoint set → **path-style** (`/{bucket}/{key}`), `forcePathStyle` semantics;
region configurable, default `us-east-1`.

## 2. What pi stores (research findings)

Agent dir = `getAgentDir()` exported from `@earendil-works/pi-coding-agent`
(respects `PI_CODING_AGENT_DIR`; `~/.pi/agent` by default — do NOT hardcode `homedir()`).

| Item | File | Notes |
|------|------|-------|
| settings + extension list | `settings.json` | `packages` array IS the installed-extension list; Pi auto-installs packages at startup, so syncing this list reproduces extensions on a new machine |
| model config | `models.json` | User endpoints/overrides; may not exist → optional |
| provider logins | `auth.json` | API keys / OAuth tokens — **secret**, drives encryption requirement |
| keybindings | `keybindings.json` | May not exist → optional |
| extension configs | scattered `*.json` at agent-dir root | e.g. `proxy-mini.json`, `web-mini.json`, `guard-mini.json`, `pi-vcc-mini.json`, `powershell-mini.json`; no standard location → §3.2 rule |
| extension code | `extensions/`, `git/`, `npm/`, `bin/` | machine-local caches → excluded |

## 3. Config batch

### 3.1 Fixed items (relative to agent dir) — the curated set (0.3.0)
1. `settings.json` (required)
2. `models.json` — if present
3. `auth.json` — if present
4. `keybindings.json` — if present

Nothing else is collected. Payload paths are validated as batch **members** —
nothing outside this set is ever writable (§8 write safety).

### 3.2 Extension configs rule — SUPERSEDED in 0.3.0
The v1 wildcard (all root `*.json` minus an exclusion list) was **removed**:
a sync tool must not know plugins' configs, and a user-managed whitelist would
itself need syncing (fragile, machine-dependent). Extension configs stay
machine-local; if one must follow the user, its machine-local entries use the
`*local*` convention inside the synced files, or a per-extension mechanism is
needed later (§13).

### 3.3 Explicitly excluded
Everything not in §3.1: `sessions/`, `cache/`, `bin/`, `install/`, `git/`,
`npm/`, `extensions/` (code), `*.jsonl` logs, all extension configs,
`models-store.json`, `crashes.json`, `mcp.json`, `pi-sync-mini.json`.

### 3.4 Volatile-fields caveat — RESOLVED in 0.3.0
The v1 problem (pi updates churning `lastChangelogVersion` /
`extensionChangelogVersions` → false divergence notices) is fixed by the sync
view: volatile keys are filtered out of views, hashes, and diffs (§3.5).

### 3.5 Sync views (0.3.0)
Each batch file is synced through a **view**: raw content minus volatile and
machine-dependent parts, with all keys canonically sorted (2-space JSON,
trailing newline). Views are what get hashed, compared (`/sync diff`), and
transferred. Filters:

- `settings.json`: drop top-level `lastChangelogVersion`,
  `extensionChangelogVersions` (volatile), `defaultTools`, `defaultProvider`,
  `defaultModel`, `defaultThinkingLevel`, `radiusIntroShown` (machine-local —
  model/thinking are chosen in conjunction with the provider). User prefs like
  `httpIdleTimeoutMs`, `hideThinkingBlock`, `outputPad`, `markdown` sync.
- `models.json`, `keybindings.json` (and any file generally): drop any object
  key containing `local` (case-insensitive, any depth) — the dumb **`*local*`
  rule**. Known over-match: `locale`. Excluded entries are preserved on pull
  (§decision #9).
- `auth.json`: keep only `type: "api_key"` entries. OAuth entries never sync
  (§decision #8); local-only api keys are preserved on pull (overwrite-only).
- Objects that become empty after filtering are dropped (no false `{}` noise).

`/sync diff` reports per-file `filteredLocal`/`filteredRemote` annotations
("hidden by sync rules") so users can see what the views exclude.

## 4. Hashing & normalization

- **Normalize before hashing AND before storing:** CRLF → LF (Win/Linux parity —
  otherwise every sync diverges). All batch files are text (JSON), so UTF-8 string
  handling is safe.
- Per file: `sha256(normalized bytes)`.
- Batch hash: `sha256("pi-sync-batch-v2\n" + sorted("path:sha256\n" lines))` over
  **sync views** (§3.5) — 0.3.0 domain bump; v1 hashes are invalid.
- Deterministic: same effective config on any machine → same hash (views are
  key-sorted, so key order never matters).

## 5. Encryption

All in Node built-in `crypto`, zero deps:

- KDF: `scrypt(password, salt16, N=32768, r=8, p=1, maxmem=64 MiB)` → 32-byte key.
  **maxmem must be explicit** (review #1): 128·r·N = exactly 32 MiB = Node's
  *default* maxmem, so defaults throw "memory limit exceeded".
- Cipher: AES-256-GCM, random 12-byte IV, 16-byte auth tag.
- **AAD binding** (review #13): header bytes `magic|version|salt|iv` passed as GCM
  AAD → envelope tampering detected by the tag.
- Blob layout (binary, `application/octet-stream`):
  `"PISM" | u8 version=1 | salt(16) | iv(12) | tag(16) | ciphertext`.
- Validate magic/version and payload shape (`{v:2, files:{string:string},
  filtered?:{…}}`; v1 → scope error) *before* attributing failures to the
  password (review #13).
- Password policy: non-empty required; warn (not block) below 8 chars (review #8).
- Payload: one JSON document `{ v:2, files:{ "<relpath>": "<view content>" },
  filtered?:{ "<relpath>": ["<dot-path>", …] } }` (0.3.0). `filtered` is
diff-report metadata only. v1 payloads are rejected with a scope error
(§decision #11).
- Wrong password / tampering → GCM tag verification fails **before any file is
  written**.
- Obfuscated password storage (§decisions #5): `passwordObf = base64(XOR(password,
  "pi-sync-mini-v1"))` in `pi-sync-mini.json`. **Not encryption** — README states
  plainly: it protects against casual peeking, not a determined attacker with
  filesystem access; real protection = file lives in user's home dir. `/sync auth`
  can re-set or clear it (cleared → prompt on every `/sync in|out`).

## 6. S3 layout & protocol

**Single object + slim metadata** (decision #7 — TaskTool parity, atomic):

```
<prefix>/                 ← "config name" from /sync auth (e.g. "pi-config/yuryk")
  snapshot.enc            encrypted batch blob (single object, overwritten by /sync out)
```

All batch files live inside the encrypted blob — the full file list arrives with
the data on GET+decrypt. Plaintext state travels in S3 user metadata
(`x-amz-meta-*`; total ~300 B, far below the 2 KB cap; TaskTool already proves
this provider handles user metadata):

| key | value |
|-----|-------|
| `hash` | combined batch hash (§4) — the sync-verdict source of truth |
| `created` | ISO-8601 push time |
| `machine` | pushing machine alias (ASCII-sanitized; base64 fallback for non-ASCII) |
| `piver` | pi version |
| `syncv` | pi-sync-mini extension version |
| `filecount` | number of files in the batch |

- **Atomic**: one object replaces as a whole — no torn writes, no write ordering,
  no cross-object consistency check.
- On `/sync in`: decrypt → recompute batch hash → must equal metadata `hash`
  (integrity + wrong-blob detection).
- No per-file hashes stored remotely in v1 → no password-free per-file diff.
  A `manifest.json` sidecar may be added in v1.1: per-file hashes are computed
  anyway during batch collection, so generating one is free and backward-compatible
  (use it if present, else decrypt).

SigV4 implementation (`s3.ts`):
- Canonical request → string-to-sign → HMAC chain → `Authorization` header;
  `x-amz-date`, `x-amz-content-sha256` (send on all ops — some S3-compatible
  providers require it), `host`, `content-type`; signed headers listed explicitly
  (review #12).
- Canonicalization details (review #12): RFC 3986 URI-encoding of path/key
  segments (space, `%`, unicode; `/` preserved); prefix trailing-slash trimmed;
  endpoint trailing-slash normalized; `host` header omits default ports (80/404),
  keeps non-default ones. AWS test vectors do NOT cover bucket/prefix edge cases
  → own unit tests for those.
- Ops needed: HEAD object, GET object, PUT object. **HEAD returns `x-amz-meta-*`
  headers with no body — that IS the remote summary source** for `/sync status`
  and the startup check (review #2).
- 404 → "no remote snapshot". **403 is ambiguous** (review #12): real S3 returns
  403 instead of 404 for a missing object when credentials lack `s3:ListBucket`.
  Required least-privilege policy documented in README: `s3:GetObject` +
  `s3:PutObject` on the prefix; on 403 show "access denied — check key/secret/
  permissions (object may also be missing)".
- Timeout: `AbortSignal.timeout(5000)` = TOTAL per-op timeout; **v1 does no
  retries** (explicit; single retry on 5xx/network is a later option, review #12).
- Single object ⇒ PUT is atomic — no upload ordering, no inconsistent-remote
  window (resolves the old two-object ordering concern, review #12).
- Unit-tested against **AWS official SigV4 test vectors** + own canonicalization
  edge cases (`tests/sigv4.test.ts`).

## 7. Local config file

`<agent-dir>/pi-sync-mini.json` (created by `/sync auth`):

```json
{
  "endpoint": "https://s3.example.com",
  "region": "us-east-1",
  "bucket": "my-bucket",
  "prefix": "pi-config/yuryk",
  "accessKeyId": "...",
  "secretAccessKey": "...",
  "passwordObf": "base64...",
  "machine": "windows-main",
  "lastSync": { "direction": "out", "batchHash": "...", "at": "ISO", "machine": "..." }
}
```

- `accessKeyId`/`secretAccessKey` stored in plaintext — same posture as TaskTool's
  `s3-config.json` and pi's own `auth.json`; documented in README.
- `machine`: free-form alias typed during `/sync auth`, shown in status / S3 metadata so
  you can see which machine last pushed. Default: `hostname()`.
- On Linux, `chmod 600` after writing (best-effort, `try/catch`).

## 8. Commands

| Command | Behavior |
|---------|----------|
| `/sync` | alias → `/sync status` |
| `/sync auth` | If unconfigured: wizard — endpoint, region, bucket, prefix ("config name"), access key id, secret, machine alias, password → **connection test** (HEAD `snapshot.enc` metadata, 404 = OK) → save. If configured: selection menu → *Reconfigure* / *Clear credentials* (removes endpoint/region/bucket/prefix/keys/`passwordObf`; KEEPS `machine` + `lastSync` so status still shows history — `pi-sync-mini.json` survives, unlike `/sync forget` which deletes the file; review #16) / *Cancel*. Changing the password while a remote snapshot exists → **warn** that the remote is undecryptable until the next `/sync out` (review #8) |
| `/sync status` | Local: file count + batch hash. Remote (if configured): HEAD metadata — `hash`, `created`, `machine`, `piver`, `filecount`. Verdict: **in sync** / **diverged** (local≠remote) / **no remote** / **error**. Shows `lastSync` info. Diverged → hints `/sync in` or `/sync out` |
| `/sync out` | Collect batch → confirm (shows file count + combined hash, to catch unintended pushes, review #15) → encrypt (stored obf password or prompt) → PUT `snapshot.enc` with `x-amz-meta-*` metadata (single atomic object) → update `lastSync`. Overwrites remote |
| `/sync in` | HEAD metadata → compare `hash` with local → if differ: **warning** (remote date, machine, file count) → confirm → GET + decrypt + verify → **merge views into local files** (§decision #9; pre-pass aborts on broken local `settings.json`) + backup + write (details in "Write safety" below) → print "run `/reload` to apply" (no auto-reload, §decision #10) → update `lastSync`. **No deletions** |
| `/sync diff` | (0.2.0, view-based since 0.3.0) HEAD → hash equal: "identical" (**no password, no GET**). Else GET + decrypt (≤3 attempts, shared `decryptWithRetry` with `/sync in`) + payload-hash verify (abort on mismatch) → per-file diff of views: identical / modified (masked line-level unified diff, 60-line cap per file) / local-only / remote-only + "hidden by sync rules" annotations. Secret-word key values → `[redacted len=N sha=…]` fingerprints (structure visible, values hidden); unparseable files hidden; formatting-only differences flagged |
| `/sync forget` | Delete local sync config (remote untouched) |

Password prompts use `ctx.ui.input()` (no native masking in pi UI — visible text;
accepted for v1, custom masked input possible later).

### Write safety for `/sync in` (review #3, #6, #7, #8)

Order: HEAD metadata → compare `hash` → warn + confirm → GET → decrypt → verify →
backup → write → reload.

- **Verify before write**: GCM tag → recompute batch hash from the decrypted
  payload → must equal metadata `hash`. A push landing between HEAD and GET makes
  the hashes differ → **abort, nothing written** (review #3).
- **Path validation** (defense in depth; GCM already authenticates with the
  password): payload paths must be **batch members** (§3.1) — reject absolute
  paths, `..` segments, drive letters, backslashes, subfolders, and anything
  outside the curated set; NEVER write `pi-sync-mini.json` itself (review #6).
  A broken local `settings.json` aborts the whole apply **before any write**;
  a broken optional file is replaced + warned.
- **Atomic writes**: temp file + rename per file — a crash cannot leave a
  half-written `settings.json`/`auth.json` (review #6).
- **Secrets at creation**: create `auth.json` / `pi-sync-mini.json` with mode
  `0600` **at creation time** on POSIX (`fs.open` mode arg, not write-then-chmod);
  no-op on Windows (ACLs) (review #6).
- **Backups**: `.sync-mini-backup/<timestamp>/` dir `0700`, files `0600` (they
  contain plaintext `auth.json`); keep last 5, prune older on write (review #6).
- **No deletions (decision locked, review #5)**: `/sync in` is overwrite-only —
  local root `*.json` files not present in the remote payload are kept untouched.
  Files removed on the pushing machine linger here; mirror/deletion-sync deferred
  to v1.1.
- **Decrypt failure ≠ dead end**: offer re-enter password, up to 3 attempts —
  covers "remote encrypted with a different machine's password" (review #8).
- **Apply**: after successful write, print "run `/reload` to apply" — **no
  auto-`ctx.reload()`** (§decision #10): a mid-session reload would clobber
  unsaved editor state and is harder to reason about. `reason === "reload"`
  still skips the startup remote check (§9) → no loop (review #7).

## 9. Startup behavior (`session_start`)

1. If not configured → do nothing.
2. Run only when `session_start` has `reason === "startup"` — skip
   `"reload" | "new" | "resume" | "fork"` to avoid reload/fork noise (review #11).
3. Compute local batch hash (in-memory, fast, no writes).
4. Fire-and-forget HEAD `snapshot.enc` (metadata only — HEAD returns `x-amz-meta-*`
   headers, no body, review #2), 3 s timeout, never blocks startup, failures
   swallowed silently (offline machines).
5. Remote exists && hash ≠ local → `ctx.ui.notify("pi-sync: remote config differs
   (pushed <date> from <machine>) — run /sync status", "warning")`; **dedupe per
   remote hash in-memory** — the same divergence notifies at most once per process,
   even across reloads (review #11).
6. Remote exists && equal → nothing (or subtle info, configurable later).
7. No remote → nothing (fresh machine: user runs `/sync in` or `/sync out` manually).

The HEAD result is cached in-memory **only for notification dedupe**; `/sync status`
always recomputes the local hash and does a fresh HEAD — the cache is invalid the
moment local files change (review #15).

## 10. Cross-platform notes

- `getAgentDir()` everywhere; `node:path.join`; no OS-specific APIs.
- CRLF→LF normalization is the Win/Linux equalizer (§4).
- Linux `chmod 600` on `pi-sync-mini.json` (best-effort).
- `auth.json` OAuth tokens: **never synced (0.3.0)** — each machine `/login`s
  itself, so refresh-token rotation can't invalidate another machine's session
  (review #9, resolved). Only `type: "api_key"` entries sync; local-only api
  keys and all OAuth entries are preserved on pull.
- Machine-local `settings.json` preferences (review #10): filtered out of the
  view and preserved on pull (0.3.0, §3.5) — set them per machine, they won't
  propagate or be overwritten.
- pi versions may differ between machines → S3 metadata records `piver`; status
  shows a hint when they differ.

## 11. Repository layout (mini template)

```
pi-sync-mini/
  package.json              name "pi-sync-mini", keywords ["pi-package"],
                            peerDeps @earendil-works/pi-coding-agent "*" only
                            (pi-tui added in v1.1 when TUI components appear,
                            review #14),
                            devDeps typescript + @types/node,
                            scripts: check (tsc -p tsconfig.check.json), test (node --test tests/*.test.ts)
  tsconfig.check.json
  .gitignore
  README.md
  PLAN.md                   (this file)
  extensions/
    sync-mini/
      index.ts              command registration, session_start hook, wiring
      config.ts             pi-sync-mini.json schema + IO + password obfuscation
      batch.ts              collection, exclusion list, normalization, hashing, metadata build/parse
      crypto.ts             scrypt + AES-256-GCM envelope (encrypt/decrypt)
      s3.ts                 SigV4 signing + HEAD/GET/PUT via fetch
  tests/
    crypto.test.ts          roundtrip, wrong password, tamper detection
    batch.test.ts           normalization, exclusion list, deterministic hash, CRLF case
    sigv4.test.ts           AWS official test vectors
```

TS/test mechanics (review #14 — verified on Node 24 / Windows cmd):
- Relative imports carry explicit `.ts` extensions (required by Node's native TS
  stripping); `tsconfig.check.json` mirrors pi-editorhint-mini's proven config:
  `allowImportingTsExtensions`, `noEmit`, `module: preserve`,
  `moduleResolution: bundler`.
- `npm test` = `node --test tests/*.test.ts` — **verified working under cmd**
  (Node ≥ 22 expands the glob itself; directory args do NOT work:
  `node --test tests` errors with "Cannot find module").
- Requires Node ≥ 23.6 for unflagged native TS stripping (dev machine: v24.21).

Dev loop: `pi -e D:/Source/pi-sync-mini/extensions/sync-mini/index.ts`;
release: git repo → `github.com/kapojko/pi-sync-mini` → add
`"git:github.com/kapojko/pi-sync-mini"` to `settings.json` `packages` (or
`pi install`).

## 12. Milestones

- **M0 — scaffold**: repo, package.json, tsconfig, README stub, `index.ts`
  registering `/sync status` → "not configured". `npm run check` green.
- **M1 — batch + hash**: `batch.ts` + exclusion list + normalization; `tests/batch.test.ts`;
  `/sync status` shows local batch summary. *No network yet.*
- **M2 — crypto**: `crypto.ts`; `tests/crypto.test.ts` (roundtrip, wrong pw, tamper).
- **M3 — S3 + auth**: `s3.ts` SigV4 + `tests/sigv4.test.ts` vectors; `config.ts`;
  `/sync auth` wizard + connection test; `/sync forget`.
- **M4 — sync ops**: `/sync out`, `/sync in` (hash warning, confirm, local backup,
  path validation, atomic writes, `ctx.reload()`), full `/sync status`.
  Manual Win↔Linux test against real bucket.
- **M5 — startup check + polish**: divergence notify, offline tolerance, README
  (incl. security limitations section), edge cases (missing files, empty batch).
- **M6 — release**: push to GitHub, install on Windows + Linux machines, verify
  round-trip sync, tag v0.1.0.

## 13. Future versions (explicitly NOT in v1)

- **Shipped early**: `/sync diff` (0.2.0, secret fingerprinting); sync views +
  curated scope + merge-on-pull (0.3.0 — the machine-local-override idea became
  the `*local*` rule + ignored-keys views instead of a v1.2 mechanism).
- **Next**: snapshot history (bucket versioning on the single object, or
  `snapshots/<ts>.enc`, keep last N) + `/sync rollback`; optional
  `manifest.json` sidecar (per-file hashes) → password-free `/sync diff`;
  masked password input component; optional mirror mode (deletion sync — the
  inverse of the overwrite-only decision); per-extension config mechanism (if
  ever needed — deliberately NOT a wildcard/whitelist, §3.2).
- **Later**: `mcp.json`, `themes/`, `prompts/`, `skills/`, user
  `AGENTS.md`/`SYSTEM.md`/`APPEND_SYSTEM.md` — each as an explicit curated
  addition with its own view rules, never via wildcard.
- **v2**: PowerShell profile snippets and Bash rc fragments relevant to pi
  (user's original idea #3) — curated, not wholesale profile sync.
- Never (by design): 3-way config merge — remote views win, local filtered
  parts preserved (0.3.0 merge, §decision #9). Concurrent syncs from two
  machines: no locking — **decision locked (Q2): plain LWW**, no `If-Match`
  conditional PUT; bucket versioning on `snapshot.enc` (if the provider
  supports it) is the safety net.

## 14. Risks & mitigations

| Risk | Mitigation |
|------|------------|
| Volatile `settings.json` fields → false divergence notices | **Resolved (0.3.0)**: volatile keys filtered out of views (§3.4–3.5) |
| Plaintext keys in `pi-sync-mini.json` | Same posture as TaskTool/pi itself; README warning; `chmod 600` on Linux |
| Obfuscated password ≠ encryption | Documented honestly; `/sync auth` can clear it → prompt-every-time mode |
| SigV4 bugs against quirky S3-compatible endpoints | Official AWS test vectors + real-bucket test in M4/M6; `x-amz-content-sha256` always sent |
| Wrong-machine `/sync in` overwrites good local config | Local backup dir before writing (§8) |
| Offline start-up hangs | 3 s timeout, fire-and-forget, all errors swallowed (§9) |
| pi schema changes between versions across machines | `piVersion` in S3 metadata (`piver`) + status hint |
| `x-amz-meta-*` ASCII-only + 2 KB cap | Slim metadata ~300 B; `machine` alias ASCII-sanitized (base64 fallback) |
| OAuth refresh-token rotation across machines invalidates synced tokens (review #9) | **Resolved (0.3.0)**: OAuth never syncs (§decision #8); each machine logs in itself |
| Machine-local `settings.json` preferences overwritten (review #10) | **Resolved (0.3.0)**: ignored-keys view + merge-on-pull preserves them (§3.5, decision #9) |
| Files deleted on machine A linger on machine B (overwrite-only, locked) | Benign; optional mirror mode in v1.1 (§13) |