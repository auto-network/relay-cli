# relay-cli — `autonet-read`

A small, dependency-light command that reads an [auto.network](https://auto.network)
share link from a terminal: it fetches the link envelope over HTTPS, opens the
end-to-end encrypted channel pinned to the organization's root key, and writes
the note (and, optionally, its attachments) to disk. The relay only ever carries
ciphertext; decryption happens here on the client.

## Build

    go build ./cmd/autonet-read

Pure Go, no C dependencies, so it cross-compiles to Linux and macOS on both
Intel and ARM from any one machine (see `.github/workflows/ci.yml`).

## Use

    autonet-read [--out DIR] [--no-attachments] [--overwrite] https://relay.auto.network/l/<token>

- writes `note.md` (the served Markdown, byte for byte)
- writes inline images to `inline/<sha256><ext>`
- downloads each attachment, verified against its `raw_sha256`

## Protocol conformance

`go test` drives the channel crypto (X25519 + HKDF-SHA256 + AES-256-GCM,
Ed25519 certificate-chain verification) against the frozen cross-language test
vectors in `testdata/channel_v1.json` — the identical bytes the Python and
browser implementations validate against. Those vectors use fixed, published
TEST keys only.
