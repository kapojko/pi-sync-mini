# pi-sync-mini — Plan and current design

Sync pi user configuration across machines through an S3-compatible provider.
The implementation is pure Node/TypeScript with built-in `crypto` and `fetch`;
there are no runtime dependencies.

Status: **0.5.0** — UUID Config IDs, authenticated v3 payloads, verified
pull/diff flows, conditional pushes, transactional local writes, and the
review fixes below. Package synchronization remains intentionally enabled;
finding 5 from the original review is excluded by the user’s decision.

## 1. Locked decisions

| # | Decision | Current choice |
|---|----------|----------------|
| 1 | Backend | Configurable S3-compatible endpoint, region, and bucket |
| 2 | Client | Built-in SigV4 + `fetch`; no AWS SDK |
| 3 | Batch | `settings.json`, `models.json`, `auth.json`, `keybindings.json` only |
| 4 | Extension configs | Not synced; no wildcard or user-managed whitelist |
| 5 | Password | Obfuscated locally, with prompt-every-sync option; not encryption |
| 6 | Startup | Fire-and-forget HEAD metadata hint; offline-tolerant |
| 7 | Object | One `users/<config-id>/snapshot.enc` object |
| 8 | OAuth | Never synced, hashed, or diffed; each machine logs in itself |
| 9 | Pull | Merge remote views with preserved local filtered material |
| 10 | Reload | Print `run /reload`; never auto-reload |
| 11 | Payload | Strict authenticated v3; v1/v2 rejected |
| 12 | Config identity | Random UUID Config ID, never a free-form security name |
| 13 | Concurrent push | Best-effort ETag conditions, explicit last-write-wins fallback |
| 14 | Package list | Synced intentionally; password + confirmation are the trust boundary |

## 2. Config identity and local schema

`pi-sync-mini.json` contains endpoint, region, bucket, `configId`, access keys,
optional `passwordObf`, machine alias, and optional last-sync history. The old
free-form `prefix` field is not part of the schema.

`generateConfigId()` uses `randomUUID()`. `normalizeConfigId()` accepts and
normalizes UUID text only. `configPrefix(id)` returns `users/<id>`; production
S3 settings never accept a user-supplied free-form prefix.

The auth wizard’s Config ID step is tri-state during reconfiguration:
keep current, enter an existing UUID, or generate a new UUID. Empty input is
an error for “enter,” not an implicit keep. Changing the ID requires an
explicit password choice and leaves the old remote object untouched. Blank
text in the other reconfiguration fields keeps their previous values; the
Config ID and password menus remain explicit.

`/sync auth` also offers a versioned `pisync1:` connection string containing
UTF-8 JSON in unpadded base64url. It includes all connection fields, machine
alias, and optional `passwordObf`, but not `lastSync`. Copying requires a
security confirmation. Import is a strict full replacement; empty input is no
change. A missing password keeps the current one only for the same Config ID,
otherwise the user chooses a password or prompt-on-every-sync. Imported
endpoints require confirmation before the remote test; declining saves with an
unverified warning. The encoding is obfuscation, not encryption, and the
extension never prints the string in notifications or errors.

The local config is replaced through a unique exclusive temp file, `fsync`,
and rename. POSIX temp/config modes are `0600`; Windows uses ACLs.

## 3. Batch and sync views

The fixed batch is collected relative to `getAgentDir()` and sorted by path.
`settings.json` is required. Optional files are skipped only when absent during
normal collection. A present optional file with a read error or malformed JSON
aborts a push/diff instead of silently disappearing. Pull has an explicit
repair mode for malformed optional files so `applyPayload` can replace them
with a warning; read errors still abort.

Views recursively sort object keys, use two-space JSON, and end with a newline.
CRLF is normalized to LF before hashing/storage. Filters are:

- `settings.json`: volatile top-level fields and machine-local provider/model/
  thinking/tool preferences.
- Any file: keys containing `local` (case-insensitive), at any depth.
- `auth.json`: only `type: "api_key"` entries; OAuth and unknown types stay
  local.

All roots must be objects. Filtered array elements are never serialized as
`null`. If any nested array entry contains machine-local material, the view
omits that array and pull preserves the whole local array. This conservative
rule avoids index-based corruption and data loss.

On pull, remote views win shared keys. Local filtered material is preserved;
local-only API keys and OAuth entries are retained. Pull never deletes local
files absent from the remote.

## 4. Hashing and authenticated payloads

Per-file hashes cover normalized view bytes. The combined hash is:

```
sha256("pi-sync-batch-v2\n" + sorted("path:sha256" lines) + "\n")
```

The encrypted v3 payload contains `{v: 3, hash, files, filtered?}`. The hash is
therefore authenticated by AES-GCM, rather than being only plaintext S3
metadata. `verifyPayload()` validates paths, normalizes content, recomputes the
hash, and optionally checks a HEAD/GET metadata hint.

Legacy v1/v2 snapshots are rejected with a re-push message. The configured test
record was migrated to a new UUID namespace; old remote objects are not deleted
by ID changes.

## 5. Encryption

- scrypt KDF: N=32768, r=8, p=1, explicit 64 MiB maxmem.
- AES-256-GCM with random salt and IV; envelope header is AAD.
- Blob magic/version/shape are checked before password attribution.
- Wrong password or tampering fails before local writes.
- Passwords must be non-empty; weak passwords produce a warning, not a block.

The saved password remains obfuscated, not encrypted. This limitation is
intentional and documented in README.

## 6. S3 layout and SigV4

```
users/<config-id>/snapshot.enc
```

Plaintext `x-amz-meta-*` fields (`hash`, `created`, `machine`, `piver`, `syncv`,
`filecount`) are hints for status/startup/confirmation, never proof of blob
equality. Pull and diff always GET, decrypt, and verify the payload.

Path-style requests encode each segment with RFC 3986 rules. `objectPath()`
returns the encoded path, and `signRequest()` receives that exact canonical
URI; it does not encode `%` a second time. The fake S3 server independently
verifies the received path and signature.

HEAD/GET return ETags. Push uses:

- `If-Match: <strong ETag>` for an existing object;
- `If-None-Match: *` for a new object.

A `412` response aborts with a rerun/status message. Only an explicit
unsupported-conditional response triggers one last-write-wins retry. Missing
or weak ETags produce a warning and last-write-wins behavior. Redirects are not
followed. HTTPS is required except for loopback development endpoints.

Required permissions are `s3:GetObject` and `s3:PutObject` on the prefix. S3
may return `403` instead of `404` without `s3:ListBucket`; this remains an
ambiguous permissions/missing-object error, not a false “no remote” verdict.
Auth saves with an unverified-remote warning for an ambiguous 403; signature
and key errors still abort.

## 7. Push flow

1. Load config and password (prompt if not saved).
2. Collect one immutable batch for both confirmation and encryption.
3. HEAD the target. If an object exists, GET it and try to decrypt/verify it
   with the current password. A wrong password, legacy payload, or corrupt blob
   makes it an **unknown remote** and requires explicit overwrite confirmation.
4. Detect remote changes between HEAD and GET; abort on metadata/ETag changes.
5. Confirm the exact file count/hash and target. Unknown remotes get a stronger
   warning.
6. Encrypt the already collected batch and PUT with the best-effort conditions.
7. Update local last-sync history only after a successful PUT.

This prevents both confirmation/upload drift and silent destruction of an
unknown remote.

## 8. Pull and diff flow

Both operations use the same verified remote loader:

1. HEAD; distinguish 404 from an existing object with invalid metadata.
2. GET; require body and valid metadata, and detect HEAD/GET changes.
3. Decrypt with saved password or up to three prompts.
4. Parse v3 and verify authenticated hash plus metadata hint.
5. Only then compare or write.

`/sync diff` does not short-circuit on equal plaintext metadata. It reports
identical only after authenticated payload verification. Diff output uses the
existing secret fingerprinting and view annotations; masking is heuristic and
is not a security boundary.

`/sync in` additionally confirms the remote/local summaries, rechecks that the
local batch has not changed, and applies the verified payload.

## 9. Transactional local application

`applyPayload()` performs these phases:

1. Parse and verify the complete payload, including required `settings.json`.
2. Read every local file before writing. Non-object/broken required local JSON
   aborts; broken optional local JSON is retained for backup/rollback.
3. Parse and merge every remote view in memory. Any malformed remote view
   aborts before backup or write.
4. Copy replaced files to a unique private backup directory (keep last 5).
5. Stage every output through a unique exclusive temp file and `fsync`.
6. Rename all staged files. If a later rename fails, restore committed files
   from raw pre-pass contents and clean temporary files.

Per-file rename is atomic, but a process crash between renames can leave a
partially committed batch. The backup directory is the documented recovery
point; the implementation does not claim crash-atomic multi-file transactions.

`auth.json` and config writes use `0600` on POSIX. Backup directories/files use
`0700`/`0600`; existing broad modes are corrected by replacement/chmod.

## 10. Security boundaries and remaining limitations

- Package installation from a pulled `packages` list is intentional per the
  user’s decision. It is guarded by the sync password and pull confirmation;
  it is not a claim that remote configuration is inherently safe code.
- A UUID namespace and password are not authorization against a malicious
  user with shared S3 write credentials. Use per-user IAM policies scoped to
  `users/<config-id>/*` or an authenticated backend for strong isolation.
- S3 keys are stored in plaintext; the password is obfuscated; backups contain
  plaintext secrets; password input is visible in the current pi UI.
- Connection strings contain S3 keys and `passwordObf`; base64url is reversible.
  Clipboard/terminal contents and visible input can expose them despite the
  copy confirmation and no-print rule.
- Plaintext metadata exposes hashes, machine aliases, timestamps, and versions.
- Diff masking is heuristic and should not be treated as a complete secret
  detector. Review provider URLs and credential-bearing fields before pull.
- Files deleted on one machine linger on another (overwrite-only policy).

## 11. Validation

- `npm run check` — TypeScript no-emit check.
- `npm test` — unit, independent fake-S3 integration, and end-to-end tests.
- `node probe-roundtrip.ts` — real-provider conditional PUT, GET/decrypt/verify,
  and apply to a temporary directory.
- `node probe-diff.ts` — real-provider read-only verified diff.

The real configured provider was used for the UUID migration and both probes;
no passwords, keys, or raw snapshot contents were printed.
