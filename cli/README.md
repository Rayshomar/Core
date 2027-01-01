# rayshomar-cli

Build from the repository root with `cargo build --release -p rayshomar-cli`. The examples assume the resulting `target/release` directory is on your path. Run `rayshomar-cli --help` for commands and add `--help` after a command for its arguments. Successful commands print one JSON object on stdout.

## Create a key and register

Use a private directory and a strong, unique passphrase. Each key file contains one [sealed signing key](../docs/protocols/data-formats.md#7-encryption-to-a-party-and-sealed-secrets). Keep it and the passphrase safe. Losing either prevents signing with that credential. The client refuses to overwrite a key.

```sh
rayshomar-cli keygen --kind p256 --key voter.key
rayshomar-cli --api https://core.example.org register --key voter.key
```

Enter the passphrase and then the organizer's one-time registration token. Core supplies the participant's registration context before the client signs. A role mismatch stops registration. For an authority, generate a separate key with `--role authority` and register directly with a token. Both roles support `p256` and `secp256k1`.

A voter can instead obtain a registration context from the organizer, check its fields, then prepare an upload offline.

```json
{
  "role": "voter",
  "core_instance_id": "0x1111111111111111111111111111111111111111111111111111111111111111",
  "election_id": "0192f4a8-7b3c-7d2e-8f1a-3b4c5d6e7f80",
  "attempt_no": 1,
  "external_id": "v1"
}
```

```sh
rayshomar-cli register --key voter.key --upload-context context.json
```

Send only the resulting JSON to the Interface. The PoP applies to that attempt. Use a new context after a restart.

## Run a development key holder

Build the native agent with `cargo build -p rayshomar-cli --features insecure-dev`. Use the binary in `target/debug`. This backend exposes the election key to the dealer and to anyone who obtains a threshold of published partials. Use only test data.

Register an authority key as above. Set `RAYSHOMAR_BOARD_TOKEN` on a trusted test workstation (it also grants management access). Choose the Core-API origin, independently confirm the attempt UUID and operator address, and use your own Kubo RPC endpoint. Keep one private state file per authority and attempt.

```sh
target/debug/rayshomar-cli --api "$API" dkg join --attempt "$ATTEMPT" --operator "$OPERATOR" --key authority.key --state attempt.agent --kubo http://127.0.0.1:5001
target/debug/rayshomar-cli --api "$API" decrypt --attempt "$ATTEMPT" --operator "$OPERATOR" --key authority.key --state attempt.agent --kubo http://127.0.0.1:5001
```

Run `dkg join` during Starting. Compare every fingerprint out of band, including Core's last entry. Check the decoded parameters, Unix times, deadlines and verifier policy before typing `APPROVE`. The CLI unlocks the signing key and encrypts the state with the same passphrase. If interrupted, rerun with the same file. Wait for `keys_checked`.

Run `decrypt` during Finishing with an accurate local clock. It waits for the approved quorum and Core's partial and reports `partial_posted` after verifying inclusion. Delete the private state after the attempt ends.

The built-in development trust list verifies a detached Ed25519 signature on the exact no-chain development manifest. Until #49 provides artifacts, only the current empty WASM list, empty protocol version, TFHE-rs 1.8.1 and `insecure-dev/v1` match. Default builds exclude the agent and its development signer.

## Vote on a development board

Use a **test election** on a development Core-API with ballot intake enabled. The default API is `http://127.0.0.1:4591`. Use HTTPS for remote connections. Set `RAYSHOMAR_BOARD_TOKEN` through your development environment for the existing Main API read routes. This bearer also grants management access. Keep it on a trusted test workstation and never distribute it to voters. Registration uses a separate one-time token.

Get the attempt UUID and trusted operator address independently and set `ATTEMPT` and `OPERATOR` to those values. Check the election and candidate order before voting.

```sh
rayshomar-cli inspect --attempt "$ATTEMPT" --operator "$OPERATOR"
rayshomar-cli vote --key voter.key --attempt "$ATTEMPT" --operator "$OPERATOR" --save vote.json
rayshomar-cli check-ballot --attempt "$ATTEMPT" --operator "$OPERATOR" --receipt vote.json
```

Enter the passphrase and then a zero-based candidate index or `blank` if allowed. The client checks the signed log, builds the proof from the committed leaf list and verifies the ballot parameters, EK and CRS before encryption. It writes the leaf, attempt and payload hash to a **new** file before submission. If submission times out, use that file to check inclusion before deciding whether to retry.

The printed receipt adds the sequence, entry and head hashes and operator signature. The entry hash identifies the append on this board. There is no EVM transaction. Pass the full printed JSON as a file to `--receipt` to verify the signature and compare the entry, or use `--leaf` and `--payload-hash` together for a manual lookup. A matching leaf and hash give `included` even while verification is pending. Check again for the final status. `mismatch` means the leaf has only other hashes and `missing` means it has no ballots. A signed log cannot rule out a withheld suffix.

Terminal prompts hide passphrases, tokens and choices. For automation, feed one line per prompt through a private stdin pipe. Key generation asks for confirmation only on a terminal. Keep secrets and choices out of shell arguments and logs.
