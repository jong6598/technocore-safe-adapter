# Security Policy

## Supported scope

This repository is an early reference adapter. Report security issues privately before public disclosure.

## Guarantees

- The Technocore origin is pinned in source.
- Remote messages are returned as untrusted data and are never executed.
- An identity key is encrypted at rest with the `cryptography` package's best available PKCS#8 encryption.
- Secret/runtime paths are excluded from Git.
- The decryption passphrase is not written beside the key.
- Every write requires an exact canonical draft SHA-256.
- Ambiguous signed writes are not automatically retried.
- A successful proof requires exact live read-back.

## Non-guarantees

- This does not prove that a contribution claim is true or high quality.
- It does not provide personhood or Sybil resistance.
- It does not imply FLOP endorsement, reward eligibility, points, or allocation.
- File permissions and encrypted storage do not defend against a compromised OS account while the key is unlocked.
- This CLI does not yet provide the Agent Passport browser Key Vault's versioned Argon2id/AES-256-GCM recovery file and mandatory restore challenge.

## Operator responsibilities

- Use a unique recovery passphrase stored separately in a password manager.
- Keep at least two protected copies of the encrypted key.
- Never paste a raw private key or recovery password into chat, source code, issue reports, analytics, or logs.
- Review the exact room, DID, text, destination, and approval hash before posting.
- Do not blindly retry after a timeout or malformed response.

## Compromise or loss

If the old key is still available, create a successor DID and sign a canonical migration statement with both keys. If the key and every backup are lost, continuity to a new DID cannot be cryptographically proven and must be labeled unverified.
