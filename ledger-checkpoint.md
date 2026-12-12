# Ledger Checkpoint Receiver Technical Design

The Checkpoint Receiver (`ledger-checkpoint`) is an independent witness service. It records the history that producer microservices committed to each ledger (an ordered audit log of committed entries). It prevents silent rewrites of that history.

The platform combines five components across producer apps and the witness:

- MongoDB Atlas for each producer ledger.
- Azure Key Vault for `ES256` signing, with one signing key per `app_id`.
- Dapr pub/sub (a publish-and-subscribe messaging system) on a single `ledger-entries` topic, backed by Redis locally and Azure Service Bus Standard in Azure.
- A non-signed `published` flag on each ledger entry in MongoDB.
- A dedicated Azure Blob Storage account (Azurite locally) owned only by `ledger-checkpoint` for immutable checkpoints (saved copies of accepted entries).

The Checkpoint Receiver must not access MongoDB, sign entries, or publish to Dapr topics. It protects previously witnessed history from rewrites. If a compromised producer can still invoke its signing key, the receiver cannot tell if a newly signed entry is legitimate.

## 1. Goals and responsibilities

The receiver enforces ten guarantees across all producer apps. Each guarantee keeps the witness history separate from producer databases and signing credentials. Together, these rules define the full security boundary of `ledger-checkpoint`.

| Requirement | Description |
| --- | --- |
| Independent history | Maintain a witness history outside MongoDB and producer apps. |
| Signature proof | Make sure that every incoming entry has a valid `ES256` signature from an approved key for its `app_id`. |
| Ownership proof | Make sure that `app_id` is authorized to write to `ledger_id`. |
| Chain continuity | Make sure that `version` and `prev_hash` (a fixed-length fingerprint of data) match the prior entry in that stream. |
| Append-only storage | Never overwrite an accepted checkpoint. |
| Replay protection | Detect duplicate messages and replay (sending an already accepted message again). |
| Gap detection | Detect missing or out-of-order versions and defer them through Dapr retry. |
| Key rotation support | Recognize approved historical key versions after key rotation (replacing an old signing key with a new one). |
| Crash recovery | Resume each stream from the last saved checkpoint. |
| Minimal privileges | Hold no MongoDB access, no signing permissions, and no Dapr publish permissions. |

The receiver acts as a witness, not as a second ledger implementation. The receiver must not do any of these actions:

- Modify producer ledger entries.
- Sign ledger entries.
- Manage signing keys.
- Publish events to Dapr topics.
- Trust a producer claim about the current version or previous checkpoint.
- Accept a replacement history.
- Access MongoDB credentials of any producer app.

## 2. Architecture

Multiple producer microservices (such as `config-ledger`) write signed entries to their own ledgers. Each producer app owns one or more logical ledgers (`ledger_id`) and signs all of them with one `ES256` signing key. Every producer publishes one generic plain-JSON event (`LedgerEntryAppended`) to the unified `ledger-entries` topic.

Other microservices (such as `ledger-chaos`) subscribe to `ledger-entries` with Dapr routing filters on `app_id` and `ledger_id`. `ledger-checkpoint` subscribes to all events on `ledger-entries` as an independent consumer. On Azure Service Bus Standard, Dapr creates a separate subscription per subscribing app so consumers never compete for messages.

`ledger-checkpoint` processes each event in six steps:

1. Parse the event and make sure that required fields are present.
2. Make sure that `app_id`, `ledger_id`, and `key_id` are on the allowlist.
3. Recompute `entry_hash` with RFC 8785 (JCS) and test the `ES256` signature.
4. Make sure that `version` and `prev_hash` match the stream cursor.
5. Write an immutable checkpoint blob with `If-None-Match: *`.
6. Update the stream cursor with conditional ETag matching.

Deploy `ledger-checkpoint` as a separate container with its own managed identity (an Azure identity tied to one service). It uses a separate Azure Blob Storage account with WORM retention (write-once, read-many storage that blocks edits and deletes).

## 3. Unified event contract

All producer apps publish one generic plain-JSON event to `ledger-entries`. Normal consumers read `entry` and `entry.payload` directly as JSON without custom decoding. No producer sends a separate domain event topic for checkpoints.

Use this plain-JSON event structure for every producer:

```json
{
  "event_version": 1,
  "event_id": "def456...",
  "entry": {
    "app_id": "config-ledger",
    "ledger_id": "app_config_ledger",
    "ledger_module_version": "0.1.0",
    "stream_key": "rate-limits",
    "version": 3,
    "actor": "alice",
    "notes": "raise limit",
    "timestamp": "2026-12-12T15:30:00Z",
    "prev_hash": "abc123...",
    "payload": {
      "enabled": true,
      "log_level": "INFO",
      "max_retries": 3,
      "rate_limit_rps": 100,
      "maintenance_mode": false
    }
  },
  "entry_hash": "def456...",
  "key_id": "https://vault/keys/config-ledger/version",
  "algorithm": "ES256",
  "signature": "base64-es256-signature"
}
```

Both producers and `ledger-checkpoint` canonicalize `entry` with RFC 8785 (JCS, a standard for deterministic JSON byte encoding) before computing SHA-256. RFC 8785 eliminates key-order, whitespace, Unicode, and floating-point drift across Python, C#, Go, and JavaScript. `ledger-checkpoint` stays completely agnostic to the schema inside `entry.payload`.

| Field | Requirement |
| --- | --- |
| `event_id` | Set equal to `entry_hash` so publish retries are deterministically identifiable. |
| `entry.app_id` | Identify the producing Dapr application (one signing key per `app_id`). |
| `entry.ledger_id` | Identify a logical ledger owned by `app_id`. |
| `entry.ledger_module_version` | Record the version of the ledger module that produced the entry. |
| `entry.stream_key` | Identify the independent hash chain (records where each entry includes the previous hash) within `ledger_id`. |
| `entry.version` | Use a monotonically increasing integer scoped to `(app_id, ledger_id, stream_key)`. |
| `entry.actor` | Provide the required human or system identity that authored the entry. |
| `entry.notes` | Provide the required human or system reason for appending the entry. |
| `entry.prev_hash` | Refer to `entry_hash` of the preceding version, or `null` for version 1. |
| `entry_hash` | Compute `sha256(jcs.canonicalize(entry))` as lowercase hex. |
| `key_id` | Use the full versioned Key Vault key identifier in Azure (or local key ID in local dev). |
| `signature` | Sign the 32-byte `entry_hash` digest with `ES256` (64-byte IEEE P1363 raw `r || s`, base64-encoded). |

## 4. Signature testing and key trust

Test signatures locally in `ledger-checkpoint` instead of calling Key Vault on every event. A mathematically valid signature is not always an authorized signature. In Azure, `ledger-checkpoint` enforces a declarative allowlist (a list of permitted items) mapping each `app_id` to its allowed `ledger_id`s and approved versioned `key_id`s.

Follow these five steps for each incoming event:

1. Make sure that `app_id` owns `ledger_id` and that `key_id` is approved for `app_id`.
2. Resolve the `ES256` public key for `key_id` through the pluggable `KeyResolver` and cache it.
3. Canonicalize `entry` with RFC 8785 (JCS) and compute SHA-256.
4. Make sure that the computed digest matches `entry_hash` and that `signature` is valid.
5. Compare `entry.prev_hash` against `last_entry_hash` in the stream cursor.

### Key rotation and local emulation

In Azure, `AzureKeyVaultKeyResolver` reads public keys from Key Vault by exact versioned `key_id` and caches them in memory. Support more than one approved key version per `app_id` during rotation so historical entries remain provable.

```text
config-ledger-signing
    |
    +-- version A (historical)
    +-- version B (current)
```

Do not trust new Key Vault key versions automatically. An unauthorized key can sign forged entries. Treat key rotation as an explicit allowlist configuration update.

In local development, keep key setup simple. `LocalPemKeyResolver` can use a single shared local PEM public key across local ledgers so developers can debug without full Key Vault ceremony.

## 5. Stream state machine and gap handling

`ledger-checkpoint` maintains one independent cursor (a saved pointer to the latest accepted entry) per `(app_id, ledger_id, stream_key)`. When a stream has no cursor yet, the receiver anchors on the first valid signed version it receives and records `start_version`. Operators can also pin `expected_start_version` for a specific stream when strict genesis enforcement is needed.

```json
{
  "app_id": "config-ledger",
  "ledger_id": "app_config_ledger",
  "stream_key": "rate-limits",
  "start_version": 1,
  "last_version": 3,
  "last_entry_hash": "def456...",
  "last_checkpoint_hash": "ghi789...",
  "status": "active"
}
```

Apply the matching action from this table to every incoming event:

| Condition | Action |
| --- | --- |
| Stream is `halted` | Record incident attempt and reject without advancing. |
| Empty stream and valid first entry | Anchor stream at `version` (must match `expected_start_version` if pinned). |
| `version == last_version + 1` | Test `prev_hash` and persist checkpoint. |
| `version <= last_version` | Load existing checkpoint and compare canonical contents. |
| `version > last_version + 1` | Detect gap and return Dapr `RETRY`. |
| `prev_hash` does not match | Record incident, halt stream, and alert. |
| Signature or `entry_hash` is invalid | Record incident, halt stream, and alert. |
| Unauthorized `app_id`, `ledger_id`, or `key_id` | Record incident, halt stream, and alert. |

### Duplicate handling

Dapr and Azure Service Bus can deliver the same event more than once. If `version <= last_version`, load the stored checkpoint blob and compare its canonical contents against the incoming entry. If the contents match, acknowledge the message as a harmless duplicate.

If the contents differ, raise a security incident and halt the stream. Do not overwrite an existing checkpoint silently. Overwriting destroys proof of tampering.

### Broker-side gap handling

Do not build a custom pending buffer in Blob Storage and do not grant `ledger-checkpoint` Dapr publish permissions. When `version > last_version + 1`, return Dapr `RETRY` so the message stays in the broker and sidecar pipeline.

Configure Dapr `resiliency.yaml` with an inbound exponential retry policy (for example `initialDelay: 5s`, `maxInterval: 30s`, `maxRetries: 5`). On Azure Service Bus Standard, set `lockDurationInSec: 300`, `lockRenewalInSec: 60`, `maxDeliveryCount: 10`, and `maxConcurrentHandlers > 1` so one waiting stream does not stall other streams. This combination gives more than 15 minutes before the message enters the dead-letter queue (storage for messages that fail repeated delivery). That window covers 60-second producer retries.

Do not let dead-lettered messages go unmonitored. Alert immediately on any message that enters the Service Bus dead-letter queue.

## 6. Two-container Blob Storage design

Azure WORM retention blocks updates and deletes on blobs, so mutable cursors and incident records must live outside the WORM container. `ledger-checkpoint` owns one dedicated Azure Blob Storage account with two containers. The `checkpoints` container uses a locked immutability policy based on time in Azure and stores one JSON blob per accepted entry at `{app_id}/{ledger_id}/{stream_key}/{version:010d}.json`. The `receiver-state` container is mutable and stores stream cursors at `cursors/{app_id}/{ledger_id}/{stream_key}.json` and incident records under `incidents/`.

```text
checkpoints/
    config-ledger/
        app_config_ledger/
            rate-limits/
                0000000001.json
                0000000002.json
                0000000003.json
receiver-state/
    cursors/
        config-ledger/
            app_config_ledger/
                rate-limits.json
    incidents/
        ...
```

Each checkpoint blob stores the full accepted `entry` along with the original signature and checkpoint chain link:

```json
{
  "format_version": 1,
  "entry": {
    "app_id": "config-ledger",
    "ledger_id": "app_config_ledger",
    "ledger_module_version": "0.1.0",
    "stream_key": "rate-limits",
    "version": 3,
    "actor": "alice",
    "notes": "raise limit",
    "timestamp": "2026-12-12T15:30:00Z",
    "prev_hash": "abc123...",
    "payload": {
      "enabled": true,
      "log_level": "INFO",
      "max_retries": 3,
      "rate_limit_rps": 100,
      "maintenance_mode": false
    }
  },
  "entry_hash": "def456...",
  "checkpoint_hash": "ghi789...",
  "prev_checkpoint_hash": "jkl012...",
  "start_version": 1,
  "key_id": "https://vault/keys/config-ledger/version",
  "algorithm": "ES256",
  "signature": "base64-es256-signature",
  "accepted_at": "2026-12-12T15:30:01Z"
}
```

### Conditional writes, concurrency, and Azurite parity

Write every checkpoint blob with this HTTP header:

```text
If-None-Match: *
```

This header blocks accidental overwrites of an existing checkpoint. Update each stream cursor in `receiver-state` with conditional ETag (`If-Match`) matching to enforce single-writer safety during restarts or scaling changes. Do not assume that setting replicas to one prevents concurrent instances.

Blob Storage does not provide atomicity (two actions completing together or not at all) across creating a checkpoint and updating a cursor. Make the immutable checkpoint the source of truth and handle all three crash points:

- Crash before checkpoint blob creation: Retry the event normally.
- Crash after checkpoint blob creation and before cursor update: Detect the identical existing checkpoint and advance the cursor.
- Crash after cursor update and before message acknowledgment: Recognize the duplicate and acknowledge the message.

In local development, run Azurite in `docker-compose.yml` so `ledger-checkpoint` exercises the real `azure-storage-blob` SDK, `If-None-Match: *`, and ETag concurrency. Because Azurite does not enforce locked time-based WORM retention policies, Azure enforces the locked WORM policy at the storage-account infrastructure layer.

## 7. Producer publication flag

Keep the non-signed `published` flag on each producer ledger entry in MongoDB. Because every producer publishes only one generic event to `ledger-entries`, one boolean flag tracks delivery state cleanly.

Two rules govern the `published` flag. First, set `published = true` only after Dapr pub/sub accepts the event. Second, retry unpublished entries reliably in a background loop after failures and restarts.

If a producer crashes after publishing and before setting `published = true`, it publishes the same entry again. Because `event_id` equals `entry_hash` and `ledger-checkpoint` is idempotent (safe to run more than once), redelivery is harmless.

Because the producer controls `published`, a compromised producer can suppress publication. Keep periodic external reconciliation (comparing two records to find missing items) against backups and checkpoints.

## 8. Read-only inspection API and auth

`ledger-checkpoint` exposes read-only HTTP and Dapr endpoints so auditors or a future UI can inspect checkpoints and incidents without giving `ledger-checkpoint` MongoDB access:

- `GET /health` for liveness probes (unauthenticated).
- `GET /dapr/subscribe` and the Dapr pub/sub callback for the local Dapr sidecar.
- `GET /metrics` for stream counts, halted streams, and failed test counters (Bearer JWT required).
- `GET /checkpoints/{app_id}/{ledger_id}/{stream_key}` for the stream cursor head and `active` or `halted` status (Bearer JWT required).
- `GET /checkpoints/{app_id}/{ledger_id}/{stream_key}/{version}` for one stored checkpoint (Bearer JWT required).
- `GET /incidents` for recorded security incidents (Bearer JWT required).

Protect `/metrics`, `/checkpoints/*`, and `/incidents` with the same `AUTH_MODE=local|entra` Bearer JWT authenticator used by `config-ledger`. Keep MongoDB reconciliation external to `ledger-checkpoint`.

## 9. Permissions and incident handling

Assign least-privilege identities across producer apps, `ledger-checkpoint`, and external auditors:

| Permission | Producer app | Checkpoint Receiver | Auditor |
| --- | --- | --- | --- |
| MongoDB read/write | Yes | No | Read-only if needed |
| Key Vault sign | Yes | No | No |
| Key Vault public key read | Optional | Yes | Yes |
| Dapr publish (`ledger-entries`) | Yes | No | No |
| Dapr subscribe (`ledger-entries`) | No | Yes | No |
| Blob `checkpoints` create | No | Yes | No |
| Blob `checkpoints` read | No | Yes | Yes |
| Blob `receiver-state` read/write | No | Yes | Read-only |
| Blob delete or policy change | No | No | No |

Separate transient operational failures from security incidents. Transient failures include duplicate events, temporary Blob Storage or Key Vault outages, and restarts. Security incidents include invalid signatures, hash mismatches, duplicate conflicts, and unauthorized keys or ledgers.

When a security incident happens, follow these five steps:

1. Record the offending event and reason in `receiver-state/incidents/`.
2. Mark the affected `(app_id, ledger_id, stream_key)` cursor as `halted`.
3. Alert operators immediately so they can freeze the full `app_id` if needed.
4. Keep unrelated streams and other microservices running normally.
5. Never reset stream state automatically or accept a replacement chain.

Alert operators if any message enters the Service Bus dead-letter queue or if no new checkpoint arrives within the expected interval.

## 10. Threat-model boundaries

Suppose an attacker compromises a producer app and can still invoke its signing key in Key Vault. The table below states which attacks `ledger-checkpoint` stops.

| Attack | Protected |
| --- | --- |
| Rewrite an already checkpointed entry | Yes |
| Re-sign the full historical chain | Yes |
| Delete historical MongoDB entries | Yes, against checkpointed history |
| Replay an old signed event | Yes |
| Publish a different entry at an existing version | Yes |
| Forge an entry for another `app_id` or `ledger_id` | Yes |
| Create and sign a fraudulent new entry for the same `app_id` | No |
| Suppress publication of a new entry | Not immediately |

The last two attacks require extra controls (independent transaction authorization or external reconciliation) if they are in scope. Do not add a second signing key inside `ledger-checkpoint`. Another signing key adds administration work without strengthening the history already protected by producer `ES256` signatures, chained checkpoint hashes, and locked WORM retention.

## 11. Implementation milestones and tests

Build the initial milestone in six steps. Leave SPA UI panels for a later update:

1. Add RFC 8785 (JCS) canonicalization and update `config-ledger` to publish `LedgerEntryAppended` on `ledger-entries` with `app_id`, `ledger_id`, `ledger_module_version`, `actor`, and `notes`.
2. Migrate `ledger-chaos` to subscribe to `ledger-entries` with Dapr routing filtered to `config-ledger` and `app_config_ledger`.
3. Build `ledger-checkpoint` with JCS + `ES256` testing, pluggable `KeyResolver`, two-container Blob Storage client, ETag cursor updates, and JWT-protected read-only API.
4. Add `dapr/resiliency.yaml`, Azurite in `docker-compose.yml`, and Azure Service Bus Standard plus Key Vault component templates.
5. Write automated unit tests covering all 16 cases below.
6. Run full end-to-end local tests against Azurite and Redis before deploying to Azure.

Automated tests required before production:

- [ ] Accept a valid `LedgerEntryAppended` event with a valid `ES256` signature and JCS hash.
- [ ] Reject an invalid `ES256` signature and halt only the affected stream.
- [ ] Reject an entry whose JCS SHA-256 hash does not match `entry_hash`.
- [ ] Reject an entry whose `prev_hash` does not match the stream cursor.
- [ ] Accept an identical duplicate event idempotently.
- [ ] Raise a security incident and halt the stream on a conflicting duplicate version.
- [ ] Return Dapr `RETRY` on a version gap without skipping the missing version.
- [ ] Reject an entry with missing or empty `actor` or `notes`.
- [ ] Reject an unauthorized `key_id` or an `app_id` writing to an unowned `ledger_id`.
- [ ] Keep historical entries provable after signing key rotation.
- [ ] Anchor an empty stream at its first valid signed version (and enforce `expected_start_version` when pinned).
- [ ] Recover after a receiver restart from Blob Storage checkpoints and cursors.
- [ ] Recover after a crash between checkpoint blob write and cursor ETag update.
- [ ] Block overwrites of an existing checkpoint via `If-None-Match: *`.
- [ ] Enforce Bearer JWT auth on `/checkpoints/*`, `/incidents`, and `/metrics`.
- [ ] Keep history consistent after a producer crash and `retry_unpublished()` redelivery.
