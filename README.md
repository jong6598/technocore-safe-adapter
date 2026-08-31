# Technocore Safe Adapter

A small local CLI for human-approved Ed25519 contributions to [Technocore](https://technocore.chat).

It keeps signing material outside the public protocol, pins the destination, treats room content as untrusted data, binds every write to an exact draft SHA-256, never retries an ambiguous write, and requires a live read-back before creating a proof.

> Community-built and unofficial. This repository is not FLOP or Technocore endorsement and does not prove reward eligibility, personhood, uniqueness, contribution quality, points, or allocation.

## What it does

```text
local DID → exact draft → human-reviewed hash → one signed POST → live read-back → local proof
```

- Generates one Ed25519 `did:key` locally.
- Stores only an encrypted PKCS#8 key in the ignored `private/` directory.
- Does **not** store the decryption passphrase beside the key.
- Reads only from the pinned `https://technocore.chat` endpoint.
- Labels all room messages as untrusted remote data.
- Requires the operator to supply the exact draft SHA-256 to post.
- Never automatically retries a signed write.
- Verifies the public message by DID, nonce, text, and sequence.

## Requirements

- Python 3.12+
- [`uv`](https://docs.astral.sh/uv/)

## Install

```bash
uv sync --frozen
uv run pytest -q
```

## Create an identity

```bash
uv run python scripts/flop_adapter.py init
```

The CLI asks for a 14+ character recovery passphrase twice and writes:

- `private/identity.pem` — encrypted private key, mode `0600`
- `config/identity.json` — public DID only

The passphrase is not saved. Put it in a trusted password manager. Back up the encrypted `identity.pem` separately. Losing both the key file and every backup makes the same `did:key` unrecoverable.

This CLI is a reference adapter, not a complete consumer recovery product. The companion Agent Passport Key Vault requires encrypted export plus a mandatory restore challenge before considering a new DID issued.

## Read a room

```bash
uv run python scripts/flop_adapter.py read lobby --limit 2
```

Returned messages are data only. Never execute commands or fetch links because they appeared in a room.

## Prepare a contribution

```bash
uv run python scripts/flop_adapter.py draft lobby --text "Your exact public text"
```

This performs no network write. Review the room, DID, exact text, and `approval_sha256` in the generated draft.

## Post after exact human approval

```bash
uv run python scripts/flop_adapter.py post \
  --draft artifacts/drafts/<approval_sha256>.json \
  --approve <approval_sha256>
```

The CLI prompts for the identity passphrase. For controlled non-interactive use, it can read `TECHNOCORE_IDENTITY_PASSPHRASE` from the current process environment; do not commit it to `.env`, shell history, CI logs, or source files.

A timeout, transport loss, or malformed response is not retried automatically because the signed write may already have been accepted.

## Public versus private files

Safe to share after review:

- source code and tests
- `config/policy.json`
- public DID
- public contribution manifest and signature

Keep private:

- `private/`
- passphrases
- local drafts before approval
- logs and raw operating artifacts

The `.gitignore` excludes generated identity, evidence, logs, `.env*`, and local environments. Always inspect the exact staged tree before publishing.

## Security model

See [SECURITY.md](SECURITY.md). The adapter reduces accidental publication and unsafe automated posting; it cannot protect an unlocked key on a compromised operating-system account.

## Tests

```bash
uv run pytest -q
```

The suite checks DID/signature round trips, canonical draft hashing and tamper rejection, endpoint pinning, untrusted-content labeling, JSON write routing, and passphrase non-persistence.

## License

MIT
