# pi-sync-mini — Plan

Sync pi user configuration across machines (Windows ↔ Linux) via an S3-compatible
bucket. Encrypted snapshot with slim plaintext S3 metadata, hash-based divergence detection,
slash-command driven. Pure Node, zero runtime dependencies — same philosophy as the
other `pi-*-mini` extensions.

Status: **M0–M5 implemented**; `/sync diff` shipped in 0.2.0 (72 tests green);
M6 release (real bucket + second machine) pending. Decisions locked 2026-12-23.

---

## 1. Locked decisions

| # | Decision | Choice |
|---|----------|--------|
| 1 | Storage backend | Custom S3-compatible provider (same as TaskTool app); endpoint/region/bucket configurable |
| 2 | S3 client | Pure Node SigV4 (built-in `crypto` + `fetch`), no aws-sdk, no rclone |
| 3 | Batch scope (v1) | The 6 items only (§3); wider scope documented as future work (§12) |
| 4 | Extension configs | All `*.json` at agent-dir root, minus exclusion list (§3.2) |
| 5 | Password | Stored **obfuscated** in `pi-sync-mini.json` (honest limitation documented); can be re-set/cleared via `/sync auth` |
| 6 | Startup | Silent remote check at `session_start`: HEAD snapshot metadata, compare hashes, notify only on divergence; skipped quietly when unconfigured/offline |
| 7 | Object layout | **Single object** `snapshot.enc` + slim `x-amz-meta-*` metadata (atomic, TaskTool parity, proven with our provider); optional `manifest.json` sidecar deferred to v1.1 (§6) |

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

## 3. Config batch (v1)

### 3.1 Fixed items (relative to agent dir)
1. `settings.json`
2. `models.json` — if present
3. `auth.json` — if present
4. `keybindings.json` — if present

### 3.2 Extension configs rule
All `*.json` files **directly** at agent-dir root, minus:

- `settings.json`, `auth.json` (already fixed items — no duplicates)
- `models-store.json` (auto-generated provider catalog)
- `crashes.json` (machine state)
- `mcp.json` (user-level MCP servers — scheduled for v1.2; must NOT slip in via the
  wildcard, review #4)
- `pi-sync-mini.json` (this extension's own config/state)

Principle: known pi-managed/volatile files are excluded; everything else at root
level `*.json` syncs.

Included automatically: `proxy-mini.json`, `web-mini.json`, `guard-mini.json`,
`pi-vcc-mini.json`, `powershell-mini.json`, any future extension's root JSON config.

Known gap (accepted for v1): configs in subfolders (e.g. `pi-blackhole/pi-blackhole-config.json`)
are not synced. Candidate for v1.1 rule `*/​*-config.json` or per-file selection UI.

### 3.3 Explicitly excluded
`sessions/`, `cache/`, `bin/`, `install/`, `git/`, `npm/`, `extensions/` (code),
`*.jsonl` incident logs, `models-store.json`, `crashes.json`, everything not matched above.

### 3.4 Volatile-fields caveat
`settings.json` contains `lastChangelogVersion` / `extensionChangelogVersions`, which
change with pi updates. They will cause occasional hash churn → an informational
"diverged" notice even when nothing user-visible changed. v1: accept (raw content hash);
documented in README. Possible later: hash over content with volatile keys stripped.

## 4. Hashing & normalization

- **Normalize before hashing AND before storing:** CRLF → LF (Win/Linux parity —
  otherwise every sync diverges). All batch files are text (JSON), so UTF-8 string
  handling is safe.
- Per file: `sha256(normalized bytes)`.
- Batch hash: `sha256("pi-sync-batch-v1\n" + sorted("path:sha256\n" lines))`.
- Deterministic: same content on any machine → same hash.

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
- Validate magic/version and payload shape (`{v:1, files:{string:string}}`)
  *before* attributing failures to the password (review #13).
- Password policy: non-empty required; warn (not block) below 8 chars (review #8).
- Payload: one JSON document `{ v:1, files:{ "<relpath>": "<utf8 content>" } }`.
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
| `/sync in` | HEAD metadata → compare `hash` with local → if differ: **warning** (remote date, machine, file count) → confirm → GET + decrypt + verify + backup + write (details in "Write safety" below) → `ctx.reload()` → update `lastSync`. Overwrites local only — **no deletions** |
| `/sync diff` | (0.2.0) HEAD → hash equal: "identical" (**no password, no GET**). Else GET + decrypt (≤3 attempts, shared `decryptWithRetry` with `/sync in`) + payload-hash verify (abort on mismatch) → per-file diff: identical / modified (masked line-level unified diff, 60-line cap per file) / local-only / remote-only. Secret-word key values → `[redacted len=N sha=…]` fingerprints (structure visible, values hidden); unparseable files hidden; formatting-only differences flagged |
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
  password): reject absolute paths, `..` segments, drive letters, backslashes,
  subfolders, and any path outside the v1 allowlist (root `*.json` minus
  exclusions + the 4 fixed files); NEVER write `pi-sync-mini.json` itself
  (review #6).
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
- **Apply**: after successful write, `ctx.reload()` (same flow as `/reload`) so
  `settings.json`/`auth.json`/`keybindings.json` take effect in-process; the
  startup remote check is skipped on `reason === "reload"` (§9) → no loop
  (review #7).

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
- `auth.json` OAuth tokens: refresh-token **rotation** on machine B can invalidate
  the token later synced back from machine A (review #9). README warning: expect
  token churn (divergence notices) and occasional re-login; for OAuth providers
  prefer re-`/login` per machine if problems appear; API-key providers are static
  and sync cleanly.
- `settings.json` may carry machine-local preferences (provider/model tied to a
  local endpoint, etc.) — wholesale sync can overwrite them (review #10). v1:
  document in README; future: machine-local-override mechanism (§13).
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

- **v1.1**: (the planned `/sync diff` shipped early in **0.2.0**, with secret
  fingerprinting — see §8); snapshot history (bucket versioning on the single object, or `snapshots/<ts>.enc`, keep last N) + `/sync rollback`;
  subfolder extension configs (`*/​*-config.json`); per-file selection UI;
  masked password input component; optional mirror mode (deletion sync — the
  inverse of the v1 overwrite-only decision).
  optional `manifest.json` sidecar (per-file hashes) → password-free `/sync diff`,
  backward-compatible (use if present, else decrypt).
- **v1.2**: wider batch — `mcp.json`, `themes/`, `prompts/`, `skills/`, user
  `AGENTS.md`/`SYSTEM.md`/`APPEND_SYSTEM.md`; machine-local-override mechanism for
  `settings.json` (review #10).
- **v2**: PowerShell profile snippets and Bash rc fragments relevant to pi
  (user's original idea #3) — curated, not wholesale profile sync.
- Never (by design): per-machine merge/3-way config merge — last-write-wins with
  divergence warning only. Concurrent syncs from two machines: no locking —
  **decision locked (Q2): plain LWW in v1**, no `If-Match` conditional PUT; bucket
  versioning on `snapshot.enc` (if the provider supports it) is the safety net.

## 14. Risks & mitigations

| Risk | Mitigation |
|------|------------|
| Volatile `settings.json` fields → false divergence notices | Accept + document (§3.4); revisit with key-stripped hashing |
| Plaintext keys in `pi-sync-mini.json` | Same posture as TaskTool/pi itself; README warning; `chmod 600` on Linux |
| Obfuscated password ≠ encryption | Documented honestly; `/sync auth` can clear it → prompt-every-time mode |
| SigV4 bugs against quirky S3-compatible endpoints | Official AWS test vectors + real-bucket test in M4/M6; `x-amz-content-sha256` always sent |
| Wrong-machine `/sync in` overwrites good local config | Local backup dir before writing (§8) |
| Offline start-up hangs | 3 s timeout, fire-and-forget, all errors swallowed (§9) |
| pi schema changes between versions across machines | `piVersion` in S3 metadata (`piver`) + status hint |
| `x-amz-meta-*` ASCII-only + 2 KB cap | Slim metadata ~300 B; `machine` alias ASCII-sanitized (base64 fallback) |
| OAuth refresh-token rotation across machines invalidates synced tokens (review #9) | README warning; re-login fallback; API-key providers unaffected (§10) |
| Machine-local `settings.json` preferences overwritten (review #10) | Documented v1; machine-local-override in v1.2 (§13) |
| Files deleted on machine A linger on machine B (overwrite-only, locked) | Benign; optional mirror mode in v1.1 (§13) |