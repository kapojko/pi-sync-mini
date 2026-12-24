# pi-sync-mini

Sync pi user configuration across machines (Windows ↔ Linux) through an
S3-compatible bucket. One encrypted object, authenticated payload hashes,
UUID-based Config IDs, and slash-command driven operation. Zero runtime
dependencies.

Full design notes: [PLAN.md](PLAN.md).

## Commands

| Command | Behavior |
|---------|----------|
| `/sync` | Status: local batch plus remote metadata hint. A matching metadata hash is **not** proof that the blob is equal. |
| `/sync auth` | Configure or reconfigure endpoint, region, bucket, keys, machine alias, Config ID, and password. The menu also supports connection strings, changing/clearing credentials, and forgetting the local config. |
| `/sync out` | Collect one batch, preflight the existing remote, confirm, encrypt, and PUT the exact confirmed snapshot. Uses ETag conditions when available. |
| `/sync in` | HEAD → GET → decrypt → verify authenticated payload → confirm → merge views into local files → backup → staged/rollback writes. Prints `run /reload to apply`; it does not auto-reload. |
| `/sync diff` | Always GET, decrypt, and verify the remote payload before comparing. Shows masked per-file diffs; metadata equality never skips verification. |

## Config IDs and authentication

A Config ID is a random UUID, not a friendly name or a password-derived value.
The object location is:

```
users/<config-id>/snapshot.enc
```

During `/sync auth`, the Config ID step is explicitly tri-state when
reconfiguring:

- **Keep current Config ID**
- **Enter existing Config ID** (to join another machine)
- **Generate new Config ID** (to create a new namespace)

Empty input is not an implicit “keep” choice for this field. Changing the ID
prompts for a password instead of silently reusing the old one. The old remote
object is left untouched and the UI warns about it. The local friendly machine
alias is independent of the Config ID.

During reconfiguration, blank input in the endpoint, region, bucket, access key
ID, secret access key, and machine alias fields keeps the previous value.
Initial setup keeps its original defaults and required-field behavior. The
Config ID and password stages retain their explicit menus.

The password is still needed to decrypt a snapshot. A Config ID is a namespace,
not a substitute for S3 authorization; see the security limitations below.

## Connection strings

`/sync auth` always offers **Connection string**, including when no connection
is configured. For a configured connection, the extension first asks for
confirmation because the string contains credentials. It then copies a
versioned string of the form `pisync1:<unpadded-base64url-json>` to the
clipboard. The payload contains endpoint, region, bucket, Config ID, access key
ID, secret access key, machine alias, and `passwordObf` when one is saved. It
does not contain `lastSync` history. Base64url is only obfuscation, not
encryption; the string must be treated like a password and never shared.

After copying (or immediately when unconfigured), the extension asks for an
optional replacement string. Empty input leaves the config unchanged; Escape
cancels. A nonempty string is strictly decoded and validated as a complete
replacement, not a partial patch. If it has no `passwordObf`, the current
password is kept only when the Config ID is unchanged; a changed Config ID
requires an explicit password choice. Local sync history is preserved.

Before contacting an imported endpoint, the extension shows only the endpoint,
bucket, and Config ID and asks for confirmation. Declining the test saves the
config with an explicit unverified-remote warning. Clipboard failure produces a
warning but still allows manual paste. The extension never prints the string
in notifications or errors; the existing visible-input limitation still applies.

## What gets synced

The curated batch is limited to pi-owned files relative to `getAgentDir()`:

- `settings.json` (required)
- `models.json` (optional)
- `auth.json` (optional)
- `keybindings.json` (optional)

Nothing else is collected. In particular, extension configs, logs, caches,
`pi-sync-mini.json`, and arbitrary root JSON files are excluded.

Each file is transformed into a canonical **sync view** before hashing,
encryption, diffing, or transfer:

| File | View excludes |
|------|---------------|
| `settings.json` | Top-level volatile fields (`lastChangelogVersion`, `extensionChangelogVersions`) and machine-local preferences (`defaultTools`, `defaultProvider`, `defaultModel`, `defaultThinkingLevel`, `radiusIntroShown`) |
| `models.json`, `keybindings.json` | Any object key containing `local` (case-insensitive), at any depth |
| `auth.json` | Everything except entries with `type: "api_key"`; OAuth and unknown entry types stay machine-local |

The `*local*` rule is intentionally simple and can over-match names such as
`locale-data`. On pull, filtered local material is preserved. If an array
contains any machine-local material, the whole array is kept local rather than
compacting or merging it by unstable indices; filtered array elements never
become `null`. All batch roots must be JSON objects.

**Package synchronization is intentionally unchanged.** The `packages` list in
`settings.json` is synced as part of the user-authored configuration. This is a
trust-boundary decision, not a claim that a pulled snapshot is safe code: the
password and the user’s confirmation are the approval boundary. Use a strong
password and review `/sync diff` before pulling.

## Payload and verification

The encrypted payload is authenticated JSON version 3:

```json
{
  "v": 3,
  "hash": "<combined batch hash>",
  "files": { "settings.json": "<canonical view>" },
  "filtered": { "settings.json": ["optional dotted paths"] }
}
```

The combined hash is inside the encrypted payload and is recomputed after
normalization. Plaintext `x-amz-meta-*` headers are only consistency hints.
Pull and diff reject a payload whose internal hash, paths, or metadata hint do
not agree. Legacy v1/v2 payloads are rejected; there is no compatibility layer.

## Write safety

`/sync in` prepares and validates every output before writing:

- Payload paths must belong to the curated batch; `settings.json` is required.
- A broken local `settings.json` aborts before any write. A malformed optional
  local file can be repaired by pull and is replaced with a warning.
- Existing files are copied to `.sync-mini-backup/<timestamp>/` (keep last 5).
- All outputs are staged through unique temporary files, then renamed. If a
  later rename fails, already committed files are restored from the pre-pass
  contents. A process crash can still leave a partially committed batch; the
  plaintext backup directory is the recovery point.
- `auth.json` and `pi-sync-mini.json` are written with mode `0600` on POSIX;
  backup directories/files use `0700`/`0600`. Windows relies on ACLs.
- Pull is overwrite-only: local files absent from the remote are not deleted.

Push collection is strict: an absent optional file is skipped, but a present
file with a read error or malformed JSON aborts instead of silently producing
an incomplete snapshot. Pull has a narrow repair mode for malformed optional
files; read errors still abort.

## S3 protocol and concurrent pushes

- Path-style addressing with per-segment RFC 3986 encoding. The exact encoded
  URL path is used for both SigV4 canonicalization and the request.
- HEAD, GET, and PUT use signed `x-amz-content-sha256` and `x-amz-date` headers.
- Push uses `If-Match` with a strong ETag for an existing object and
  `If-None-Match: *` for a new object. A `412` precondition failure aborts; it
  never triggers an unconditional retry.
- If the provider explicitly reports conditional writes as unsupported, push
  retries once with last-write-wins and warns. Without a strong ETag it also
  warns and uses last-write-wins.
- Redirects are not followed. Use HTTPS; plain HTTP is accepted only for
  loopback development endpoints.

Required permissions are `s3:GetObject` and `s3:PutObject` on the configured
prefix. Without `s3:ListBucket`, S3 can return `403` instead of `404` for a
missing object. Auth saves with an explicit unverified-remote warning for an
ambiguous `AccessDenied`/missing-object 403; signature/key errors still abort.

## Security limitations

- The saved password is obfuscated (base64 + XOR), **not encrypted**. It protects
  against casual peeking only. The config file’s POSIX mode is `0600`; use a
  strong password.
- Connection strings contain the S3 keys and `passwordObf`; base64url is not
  encryption. Clipboard/terminal contents and visible input can expose them,
  even though copying requires confirmation and the string is not printed.
- S3 access keys and the obfuscated password are stored in
  `pi-sync-mini.json` in plaintext/obfuscated form respectively.
- Backups contain plaintext secrets, including `auth.json`.
- Password input is visible because the current pi UI has no masking input.
- S3 metadata exposes the batch hash, machine alias, timestamps, and versions.
- Diff secret masking is heuristic. It fingerprints secret-looking keys, but it
  is display hardening, not a security boundary; review provider endpoints and
  other credential-bearing fields before pulling.
- A Config ID and password do not stop a malicious user with shared S3 write
  credentials from issuing a direct PUT. For real multi-user isolation, scope
  IAM credentials to `users/<config-id>/*` or use an authenticated backend.

## Migration

The 0.4.0 format uses UUID Config IDs and authenticated v3 payloads. The single
configured test record was migrated to a new UUID namespace; the old remote
object was left untouched. Existing installations should re-run `/sync auth`,
choose the desired Config ID explicitly, and push once from a trusted machine.
Do not expect old free-form prefixes or v2 snapshots to remain readable.

## Development

```
npm run check   # TypeScript, no emit
npm test        # unit + fake-S3 integration + end-to-end tests
node probe-roundtrip.ts  # real-provider write/verify/apply-to-temp probe
node probe-diff.ts       # real-provider read-only verified diff probe
```

The probes use the configured provider and saved password, print no secrets,
and apply round-trip output only to a temporary directory. The fake S3 server
independently checks received paths/signatures and can simulate ETag and
conditional-write behavior.
