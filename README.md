# gh-paradrop

A GitHub CLI extension that pushes large files straight to GitHub — encrypted and
chunked locally, stored as release assets in a private repository you own.

```bash
gh extension install shaoyanji/gh-paradrop
gh paradrop init --create            # create gh-paradrop-keys + gh-paradrop-encrypted (private)
gh paradrop push ./big.iso           # AES-256-GCM encrypt, chunk, upload
gh paradrop ls                       # list payloads (--json for scripts)
gh paradrop inspect <id>             # chunk layout, sizes, hashes
gh paradrop pull <id> -o big.iso     # download, decrypt, verify, reassemble
gh paradrop rm <id> --yes            # delete the release and its index entry
```

## How it works

- **Local encryption.** Every chunk is encrypted with AES-256-GCM before it leaves
  the machine. A chunk is a sequence of 1 MiB GCM segments, so encryption and
  decryption stream with bounded memory. A random 4-byte nonce prefix plus the
  segment counter makes each nonce unique, and the chunk index is authenticated
  as additional data so chunks cannot be swapped.
- **Chunking.** Files are split into chunks of 500 MiB by default (`--chunk-size`
  to change), well under GitHub's 2 GB release-asset limit. Each chunk is uploaded
  as its own release asset (`<id>-0000.pdp`, …) in a per-payload release, so a
  large file is never one giant asset.
- **Where things go.**
  - `gh-paradrop-encrypted` (private): one prerelease per payload, tag = payload id
    (`pd-YYYYMMDD-xxxxxx`), assets = encrypted chunks.
  - `gh-paradrop-keys` (private): `keys.json` — the base64 AES-256 key plus one index
    entry per payload (name, size, sha256, chunk size, per-chunk metadata, release
    id, created-at). Reads/writes go through the GitHub Contents API with
    SHA-based optimistic locking: a 409 Conflict re-reads, re-applies the change
    and retries.
- **Integrity.** The plaintext sha256 of each chunk and of the whole file is
  recorded in `keys.json`; `pull` verifies both, plus the total size, and writes
  the output atomically (temp file + rename).
- **Transport.** Metadata and releases use `go-gh`'s REST client; chunk uploads
  stream to `uploads.github.com` over the authenticated HTTP client; downloads
  stream from the release-asset API with `Accept: application/octet-stream`.

Nothing is uploaded in plaintext and the key never leaves `keys.json`.

**Repository names.** The two private repositories default to `gh-paradrop-keys`
and `gh-paradrop-encrypted` — deliberately *not* the `paradrop-keys` /
`paradrop-encrypted` names the paradrop.net GitHub App uses. Override them with
`--keys-repo <name>` / `--enc-repo <name>` (persistent flags) or the environment
variables `PARADROP_KEYS_REPO` / `PARADROP_ENC_REPO`; the flag wins over the env
var, and the `gh-paradrop-*` default applies when neither is set.

## Commands

| Command | Flags | Purpose |
| --- | --- | --- |
| `init` | `--create`, `--dry-run` | Verify the two private repos + `keys.json`; `--create` makes missing repos and a fresh key. Idempotent. |
| `push <file>` | `--chunk-size`, `--dry-run` | Encrypt locally, upload chunk assets, index the payload. `--dry-run` prints the chunk plan only. |
| `ls` | `--json` | List payloads (newest first). |
| `pull <id\|name>` | `-o/--output`, `--force` | Download, decrypt, verify, reassemble. Refuses to overwrite without `--force`. |
| `inspect <id\|name>` | `--json` | Show metadata and the chunk layout. |
| `rm <id>` | `--yes`, `--dry-run` | Delete the release (and its assets) and the `keys.json` entry. Refuses without `--yes`. |

Payload references are an exact id (`pd-20261224-abc123`) or a unique file name.

## Build

```bash
go build ./...
go test ./...
```

Releases are built by `.github/workflows/release.yml`
(`cli/gh-extension-precompile@v2`) on `v*` tags: static binaries for Linux,
macOS and Windows are attached to the GitHub Release, which makes
`gh extension install shaoyanji/gh-paradrop` work.

## Layout

```
cmd/            init, push, ls, pull, inspect, rm (cobra)
internal/crypto streaming AES-256-GCM + chunking
internal/store  go-gh REST/HTTP client, keys.json CAS, releases
internal/guard  size/chunk sanity checks and --dry-run reporting
```
