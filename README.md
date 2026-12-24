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
| `/sync out` | push: collect sync views → encrypt → single atomic PUT (last-write-wins) |
| `/sync in` | pull: decrypt remote → verify hash → **merge views into local files** (filtered-out local parts preserved) → backup replaced files → atomic write → prints `run /reload to apply` (no auto-reload) |
| `/sync diff` | per-file local↔remote comparison of sync views: identical / modified (line-level unified diff) / local-only / remote-only, with "hidden by sync rules" annotations. Secret-looking values are fingerprinted (`[redacted len=N sha=…]`), never shown; password only needed when diverged (hash-equal short-circuits without decryption) |

Config management — reconfigure, change password, clear credentials, forget
(delete the local config file; remote untouched) — lives exclusively in the
`/sync auth` menu.

## What gets synced

**0.3.0: a curated set of pi's own files — and only those.** Batch = files
relative to the pi agent dir (`getAgentDir()`):

- `settings.json` (required — carries the `packages` list, so the extension set
  reproduces on a new machine), `models.json`, `auth.json`, `keybindings.json`
  (optional, synced when present)
- **Nothing else.** Extension configs (`web-mini.json`, `trust.json`,
  `powershell-mini.json`, …) are never synced: a sync tool must not know
  plugins' configs, and a user-managed whitelist would itself need syncing.
  If an extension's config must follow you, rename its machine-local entries
  with the `*local*` convention below — or wait for a per-extension mechanism.

Each file syncs through a **sync view** — the raw content minus volatile and
machine-dependent parts, with keys canonically sorted (2-space JSON). Hash,
diff, and payload all operate on views, so filtered differences never cause
divergence:

| file | view excludes |
|------|---------------|
| `settings.json` | top-level `lastChangelogVersion`, `extensionChangelogVersions` (volatile); `defaultTools`, `defaultProvider`, `defaultModel`, `defaultThinkingLevel`, `radiusIntroShown` (machine-local — model/thinking are chosen in conjunction with the provider) |
| `models.json` | any `*local*` entry (see rule below) |
| `auth.json` | everything except `type: "api_key"` entries — **OAuth credentials never sync** (each machine `/login`s itself; rotation would invalidate the other machine's session) |
| `keybindings.json` | any `*local*` entry |

**The `*local*` rule** (all files, any depth): an object key containing
`local` (case-insensitive) marks a machine-local entry — excluded from the
view, and **preserved on pull** (never overwritten by remote). Known
over-match: `locale` contains `local`. On `/sync in`, local entries the views
filter out are kept verbatim; remote views win on shared keys.

Excluded from the batch entirely: `sessions/`, `cache/`, `git/`, `npm/`,
`bin/`, `install/`, extension code, `*.jsonl` logs, `pi-sync-mini.json`
(own config), and every non-batch root `*.json`.

**Migration (0.2.x → 0.3.0):** pre-0.3.0 snapshots (v1 payload, wildcard
scope) are rejected with "run /sync out on the source machine" — no
compatibility layer. One push from any machine replaces them.

## How it works

- **Hash**: SHA-256 over sorted `path:sha256` lines of the **sync views**
  (`pi-sync-batch-v2` domain) — CRLF and key-reorder noise collapse by
  construction, so Windows and Linux agree on identical config.
- **Encryption**: AES-256-GCM, scrypt KDF (N=32768, r=8, explicit 64 MiB maxmem),
  envelope header bound as AAD. Wrong password fails *before any file is written*.
- **S3 layout**: one object `<prefix>/snapshot.enc` (encrypted batch) + plaintext
  `x-amz-meta-*` (`hash`, `created`, `machine`, `piver`, `syncv`, `filecount`).
  Path-style addressing; SigV4 verified against AWS official test vectors.
- **Write safety** (`/sync in`): payload paths must be batch members (nothing
  else is writable), recomputed view hash must equal remote metadata hash
  **before any write**, a broken local `settings.json` aborts the pull entirely
  (broken optional files are replaced + warned), replaced files backed up to
  `.sync-mini-backup/<timestamp>/` (keep last 5), temp-file+rename atomic
  writes, `auth.json` created with mode 0600 on POSIX.
- **Merge-on-pull**: remote views win on shared keys; local parts the views
  filter out (ignored settings keys, `*local*` entries, OAuth credentials,
  local-only api keys) are preserved verbatim.
- **Overwrite-only**: `/sync in` never deletes local files absent from the remote.
- **Diff masking** (`/sync diff`): string values under key names containing secret
  words (`key`/`secret`/`token`/`password`/`credential`/`access`/`refresh`,
  word-boundary matched — `exaApiKey` matches, `monkey` doesn't) are replaced with
  one-way fingerprints. Structural changes stay visible (provider login added in
  `auth.json`, key rotation via fingerprint change); values never reach the diff
  output. Display-only — sync itself transfers view content.
- **OAuth never leaves the machine**: not synced, not hashed, not diffed — the
  other machine `/login`s itself. This also removes refresh-token-rotation churn.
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
  API keys (OAuth tokens never sync). `/sync auth` can clear the stored password →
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

- **Extension configs don't sync** (0.3.0 design decision): each machine
  configures its extensions itself. Machine-local entries inside the synced
  files follow the `*local*` naming convention.
- OAuth logins are per-machine by design: `/login` on each machine. API-key
  providers sync cleanly and statically.
- The `*local*` rule is a name-based dumb rule: `locale-data` matches (and is
  excluded) because `locale` contains `local`. Rename to avoid surprises.
- Machine-local `settings.json` prefs (`defaultProvider`, `defaultModel`,
  `defaultThinkingLevel`, `defaultTools`, …) are ignored by sync — set them per
  machine, they won't propagate (the provider/model pair differs per machine).
- Concurrent pushes: plain last-write-wins, no locking. Bucket versioning on
  `snapshot.enc` (if your provider supports it) is the safety net.
- Files deleted on machine A linger on machine B (overwrite-only policy).
- Pre-0.3.0 remote snapshots are rejected (scope change) — re-push once.

## Development

- `npm run check` — typecheck (`tsc`, noEmit)
- `npm test` — unit + integration + e2e tests (98 tests; Node native TS stripping)
- `pi -e ./extensions/sync-mini/index.ts` — run against a real pi instance
- `node probe-roundtrip.ts` / `node probe-diff.ts` — real-bucket manual probes
  (read-only; print no secrets)

Modules: `batch.ts` (collection/hashing/metadata), `views.ts` (sync-view
filters + merge helpers), `crypto.ts` (envelope), `s3.ts` (SigV4 + client),
`config.ts` (schema/IO/obfuscation), `sync.ts` (orchestration + merge-on-pull),
`diff.ts` (per-file diff + secret masking), `index.ts` (commands + startup hook).