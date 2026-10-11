# ADR-0019: Passphrase-encrypted DSK share backups

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

If too many key holders lose their DSK share, the tally can never be decrypted and the attempt fails (T8). Options were: no backup (rely on a margin *n > t*), a passphrase-encrypted export, sealing under a synced passkey, or a future resharing protocol.

## Decision

- The DKG module offers a **passphrase-encrypted backup export** of the authority's DSK share (memory-hard key derivation, e.g. Argon2id, plus authenticated encryption). The authority stores it offline.
- Import restores the share on a new device.
- Backups MUST be deleted when the attempt ends, and the client reminds the authority to do so.
- Choosing *n* with a margin above *t* remains recommended.

## Consequences

- **Positive:** a lost or broken device no longer means a lost share.
- **Negative:** each backup is an extra copy that can be stolen (new threat T20). Its security depends on the passphrase and on the authority deleting it after the election.
- **Follow-ups:** backup file format (versioned, bound to `session_id` and party index).

## Related

- [key-generation.md §6](../protocols/key-generation.md#6-storing-dsk-shares), [wasm/Design.md §5](../../wasm/Design.md#5-module-dkg)
