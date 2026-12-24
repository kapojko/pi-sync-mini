# pi-sync-mini

Sync pi user configuration across machines (Windows ↔ Linux) via an S3-compatible
bucket. One encrypted object + slim plaintext metadata, hash-based divergence
detection, slash-command driven. Zero runtime dependencies.

Full design and milestone history: [PLAN.md](PLAN.md).

## Commands

| Command | Behavior |
|---------|----------|
| `/sync` | status: local batch + remote verdict (in sync / diverged / no remote / error) |
| `/sync auth` | wizard: endpoint, region, bucket, keys, machine alias, config name (prefix), password; connection test. Menu when already configured: reconfigure / change password / clear credentials / forget |
| `/sync out` | push: encrypt local batch → single atomic PUT (last-write-wins) |
| `/sync in` | pull: decrypt remote → verify hash → backup replaced files → atomic write → `ctx.reload()` |
| `/sync diff` | per-file local↔remote comparison: identical / modified (line-level unified diff) / local-only / remote-only. Secret-looking values are fingerprinted (`[redacted len=N sha=…]`), never shown; password only needed when diverged (hash-equal short-circuits without decryption) |

Config management — reconfigure, change password, clear credentials, forget
(delete the local config file; remote untouched) — lives exclusively in the
`/sync auth` menu.

## What gets synced

Batch = files relative to the pi agent dir (`getAgentDir()`):

- `settings.json` (required — also carries the `packages` list, so the extension
  set reproduces on a new machine), `models.json`, `auth.json`,
  `keybindings.json` (optional, synced when present)
- every other root-level `*.json` (extension configs like `proxy-mini.json`,
  `web-mini.json`, …), **minus**: `models-store.json`, `crashes.json`,
  `mcp.json`, `pi-sync-mini.json` (own config), and the fixed items above

Excluded: `sessions/`, `cache/`, `git/`, `npm/`, `bin/`, `install/`, extension
code, `*.jsonl` logs. Not synced in v1: `mcp.json`, `themes/`, `prompts/`,
`skills/`, user `AGENTS.md` (roadmap in PLAN §13).

## How it works

- **Hash**: SHA-256 over sorted `path:sha256` lines, CRLF→LF normalized first —
  identical content on Windows and Linux yields the identical hash.
- **Encryption**: AES-256-GCM, scrypt KDF (N=32768, r=8, explicit 64 MiB maxmem),
  envelope header bound as AAD. Wrong password fails *before any file is written*.
- **S3 layout**: one object `<prefix>/snapshot.enc` (encrypted batch) + plaintext
  `x-amz-meta-*` (`hash`, `created`, `machine`, `piver`, `syncv`, `filecount`).
  Path-style addressing; SigV4 verified against AWS official test vectors.
- **Write safety** (`/sync in`): payload paths validated (root `*.json` only,
  never `pi-sync-mini.json`), recomputed hash must equal remote metadata hash,
  replaced files backed up to `.sync-mini-backup/<timestamp>/` (keep last 5),
  temp-file+rename atomic writes, `auth.json` created with mode 0600 on POSIX.
- **Overwrite-only**: `/sync in` never deletes local files absent from the remote.
- **Diff masking** (`/sync diff`): string values under key names containing secret
  words (`key`/`secret`/`token`/`password`/`credential`/`access`/`refresh`,
  word-boundary matched — `exaApiKey` matches, `monkey` doesn't) are replaced with
  one-way fingerprints. Structural changes stay visible (provider login added in
  `auth.json`, key rotation via fingerprint change); values never reach the diff
  output. Display-only — sync transfers raw content.
- **Startup**: silent `HEAD` at session start (3 s timeout, offline-tolerant);
  one warning per divergence per process if local ≠ remote.

## Install

```
pi install git:github.com/kapojko/pi-sync-mini
```

(or add `git:github.com/kapojko/pi-sync-mini` to the `packages` array in
`~/.pi/agent/settings.json`). Requires Node ≥ 23.6 (native TS stripping).

## Required S3 permissions

Least privilege: `s3:GetObject` + `s3:PutObject` on the configured prefix
(the prefix acts as the "config name" namespace — one bucket can host several
independent pi-sync configs). Note: without `s3:ListBucket`, real S3 answers
403 (not 404) for a missing object; the status message stays ambiguous on
purpose. Redirects are never followed.

## Security limitations (read this)

- **The sync password is stored obfuscated, not encrypted**
  (base64+XOR in `pi-sync-mini.json`). It protects against casual peeking only;
  the real protection is the file living in your home dir (mode 0600 at
  creation on POSIX). Use a strong password — the blob encrypts `auth.json`
  API keys/OAuth tokens. `/sync auth` can clear the stored password →
  prompt-every-sync mode.
- **S3 keys are stored in plaintext** in `pi-sync-mini.json` (same posture as
  pi's own `auth.json` and TaskTool's `s3-config.json`).
- **Backups contain plaintext secrets**: `.sync-mini-backup/` holds pre-sync
  copies including `auth.json` (0600/0700 on POSIX, keep last 5). Delete freely.
- **Password input is visible** (pi's `ctx.ui.input` has no masking in v1).
- Changing the password (`/sync auth` → Change password, or Reconfigure)
  leaves an existing remote snapshot undecryptable until the next
  `/sync out` (the flow warns about this).

## Caveats

- `settings.json` carries volatile fields (`lastChangelogVersion`, …) — pi
  updates can cause an informational "diverged" notice with no real change.
- `settings.json` may also carry machine-local preferences; wholesale sync can
  overwrite them (roadmap: machine-local overrides, PLAN §13).
- OAuth refresh-token rotation can invalidate tokens synced between machines;
  expect occasional churn — re-`/login` per machine if a provider misbehaves.
  API-key providers are static and sync cleanly.
- Concurrent pushes: plain last-write-wins, no locking. Bucket versioning on
  `snapshot.enc` (if your provider supports it) is the safety net.
- Files deleted on machine A linger on machine B (overwrite-only policy).

## Development

- `npm run check` — typecheck (`tsc`, noEmit)
- `npm test` — unit + integration + e2e diff tests (72 tests; Node native TS stripping)
- `pi -e ./extensions/sync-mini/index.ts` — run against a real pi instance

Modules: `batch.ts` (collection/hashing/metadata), `crypto.ts` (envelope),
`s3.ts` (SigV4 + client), `config.ts` (schema/IO/obfuscation), `sync.ts`
(orchestration), `diff.ts` (per-file diff + secret masking), `index.ts`
(commands + startup hook).