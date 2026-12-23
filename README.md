# pi-sync-mini

Sync pi user configuration across machines (Windows ↔ Linux) via an S3-compatible
bucket: encrypted snapshot + slim plaintext S3 metadata, hash-based divergence
detection, slash-command driven. Zero runtime dependencies.

> **Status: under construction** — see [PLAN.md](PLAN.md) for the full design
> and milestone progress.

## Commands (planned)

| Command | Behavior |
|---------|----------|
| `/sync` | show sync status |
| `/sync auth` | configure endpoint / keys / bucket / prefix / password |
| `/sync in` | pull remote snapshot, decrypt, overwrite local (no deletions) |
| `/sync out` | push encrypted local snapshot (last-write-wins) |
| `/sync forget` | delete local sync config |

## Install (after v0.1.0 release)

Add to `~/.pi/agent/settings.json` packages: `git:github.com/kapojko/pi-sync-mini`,
or run `pi install git:github.com/kapojko/pi-sync-mini`.

## Development

- `npm run check` — typecheck (`tsc`, noEmit)
- `npm test` — unit tests (Node native TS stripping; requires Node ≥ 23.6)
- `pi -e ./extensions/sync-mini/index.ts` — run against a real pi instance