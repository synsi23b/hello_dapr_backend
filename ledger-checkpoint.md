# Ledger Checkpoint Receiver Technical Design

The Ledger Checkpoint Receiver is an independent witness. It records the history that the application committed to a ledger (an ordered record of committed transactions). It prevents silent rewrites of that history.

The existing architecture already includes five components:

- MongoDB Atlas for the ledger.
- Azure Key Vault for signing.
- Dapr pub/sub (a publish-and-subscribe messaging system) for durable delivery.
- A publication flag on each ledger record.
- Azure Blob Storage for independent, read-only checkpoints (saved copies of accepted records).

This design keeps all five components. The receiver must not access MongoDB, sign records, or control the application.

The receiver protects previously witnessed history from rewrites. If a compromised application can still use the signing key, the receiver cannot tell if a newly signed transaction is legitimate. That risk is a separate authorization problem.

## 1. Goals and responsibilities

The receiver must enforce the ten guarantees in the table below. Each guarantee keeps the witness history separate from the application and its database. These rules define the full security boundary of the receiver.

| Requirement | Description |
| --- | --- |
| Independent history | Maintain a history outside MongoDB and the application. |
| Signature proof | Make sure that every incoming ledger record has a valid signature. |
| Chain continuity | Make sure that each sequence number and previous hash (a fixed-length fingerprint of data) match the prior record. |
| Append-only storage | Never overwrite an accepted checkpoint. |
| Replay protection | Detect duplicate messages and replay (sending an already accepted message again). |
| Gap detection | Detect missing or out-of-order records. |
| Key rotation support | Recognize approved historical keys after key rotation (replacing an old signing key with a new one). |
| Crash recovery | Resume from the last saved checkpoint. |
| Auditability | Keep enough data to rebuild and inspect the chain independently. |
| Minimal privileges | Hold no database write access and no signing permissions. |

The receiver acts as a witness, not as a second ledger implementation. The receiver must not do any of these actions:

- Modify ledger records.
- Sign ledger records.
- Manage signing keys.
- Trust the current sequence that the application reports.
- Trust the previous checkpoint that the application reports.
- Accept a replacement history.
- Access the MongoDB credentials of the application.

## 2. Architecture

The ledger application runs with MongoDB Atlas, Key Vault, and a Dapr publisher. It creates, signs, and commits ledger records. It then publishes durable events that carry the full signed ledger record.

The receiver runs independently and processes each event in six steps:

1. Read the event and make sure that its schema is valid.
2. Make sure that the signature is valid.
3. Make sure that the sequence and hash chain (records where each record includes the previous hash) match.
4. Test the event for duplicates and replays.
5. Save an immutable checkpoint.
6. Advance the state of the receiver.

The receiver writes each accepted record to a separate Azure Blob Storage account. That storage account uses WORM retention (write-once, read-many storage that blocks edits and deletes). It holds an independent, append-only history of accepted ledger records.

Deploy the receiver as a separate application or container. Give it its own managed identity (an Azure identity tied to one service). The receiver can share the existing Dapr infrastructure, but it must use a separate deployment identity and separate configuration.

## 3. Event contract

Send the complete signed ledger record in each event. Do not send a notification that tells the receiver to read a record from MongoDB. Sending the full record removes all MongoDB dependencies from the receiver.

Use an event contract with this structure:

```json
{
  "eventType": "ledger.record.committed",
  "eventVersion": 1,
  "eventId": "unique-event-id",
  "ledgerId": "production-ledger",
  "record": {
    "sequence": 1043,
    "recordId": "record-1043",
    "timestamp": "2026-12-12T15:30:00Z",
    "previousHash": "abc123...",
    "recordHash": "def456...",
    "hashAlgorithm": "SHA-256",
    "signatureAlgorithm": "RS256",
    "keyId": "https://vault/keys/ledger-signing/version",
    "signature": "base64url-signature",
    "payload": {
      "example": "original ledger data"
    }
  }
}
```

Each field in `record` follows a strict rule. The table below states the requirement for each critical field. Every record must follow canonical (serialized in one fixed, repeatable format) encoding so hashes match everywhere.

| Field | Requirement |
| --- | --- |
| `sequence` | Use a monotonically increasing integer scoped to one ledger. |
| `previousHash` | Refer to the hash of the preceding record. |
| `recordHash` | Reproduce this hash from the canonical record contents. |
| `keyId` | Use the full versioned key identifier from Key Vault. Do not use only the key name. |
| `signature` | Cover `sequence`, `ledgerId`, `previousHash`, and the record contents, directly or through a hash of all four. |

If the existing signature covers only a payload hash without `sequence` and `previousHash`, fix the signature format before you build the receiver. Otherwise, an attacker can reorder signed payloads without breaking the signature. The receiver must test the original cryptographic commitment instead of trusting a claim from the application.

## 4. Signature testing

Test signatures locally instead of calling Key Vault for every event. The receiver needs the public key for the exact version of the signing key. The receiver can read that public key from Key Vault and cache it.

Follow these five steps for each incoming event:

1. Find the public key for the exact key version in `keyId`.
2. Make sure that `keyId` belongs to an approved signing key for the ledger.
3. Serialize the signed fields in canonical form and compute SHA-256.
4. Test the signature with the cached public key.
5. Compare `previousHash` against the current trusted head of the receiver.

A mathematically valid signature is not always an authorized signature. Configure the receiver with an explicit allowlist (a list of permitted items) of signing keys and algorithms. Reject any event that uses a key or algorithm outside that list.

### Key rotation

Support more than one approved key version at the same time. Historical records signed by an older key version stay provable after rotation.

```text
ledger-signing
    |
    +-- version A (historical)
    +-- version B (current)
```

Do not trust every new key version in Key Vault automatically. An unauthorized key can sign false records. Treat key rotation as an explicit, authorized configuration change in the receiver.

## 5. Receiver state machine

The receiver keeps its own current state independently of MongoDB. It stores this state in the independent storage account for checkpoints.

```json
{
  "ledgerId": "production-ledger",
  "lastSequence": 1042,
  "lastRecordHash": "abc123...",
  "lastCheckpointHash": "def456..."
}
```

For each incoming event, apply the matching action from this table:

| Condition | Action |
| --- | --- |
| Sequence equals expected next | Continue testing. |
| Sequence equals an already processed value | Test for a duplicate. |
| Sequence is less than current | Reject as stale or replay. |
| Sequence is greater than expected next | Detect a gap and defer. |
| `previousHash` does not match | Reject and alert. |
| Signature is not valid | Reject and alert. |
| Signing key is unknown | Quarantine and alert. |
| Hash does not match payload | Reject and alert. |

### Duplicate handling

Dapr can deliver the same event more than once. The sequence below shows a duplicate delivery of record 1043.

```text
1042 -> accepted
1043 -> accepted
1043 -> duplicate
1044 -> accepted
```

If sequence 1043 already exists, compare its full canonical checkpoint contents against the incoming event. If the contents match, treat the message as a harmless redelivery. If the contents differ, raise a serious integrity incident.

Do not overwrite an existing checkpoint silently. Overwriting hides tampering with the ledger history.

### Missing records

Suppose the receiver accepted 1042 and receives 1044. Do not accept 1044. The receiver must wait for 1043.

You have two ways to handle 1044. You can return a retryable failure so Dapr redelivers 1044 later. Or you can save 1044 in a queue for pending events, acknowledge it, and process it after 1043 arrives.

Start with the retryable failure approach if the retry and dead-letter configuration of your Dapr component meets your recovery needs. Do not allow a permanently missing event to move silently into a dead-letter queue (storage for messages that fail repeated delivery). A silent drop stops ledger progress without alerting operators.

## 6. Checkpoint storage design

Store one immutable object in Azure Blob Storage for each accepted ledger record. Name each object with the ledger ID and a zero-padded sequence number.

```text
ledger-checkpoints/
    production-ledger/
        0000000001.json
        0000000002.json
        0000000003.json
        ...
```

Each checkpoint object must include these fields:

```json
{
  "formatVersion": 1,
  "ledgerId": "production-ledger",
  "sequence": 1043,
  "recordId": "record-1043",
  "recordHash": "def456...",
  "previousRecordHash": "abc123...",
  "checkpointHash": "ghi789...",
  "previousCheckpointHash": "jkl012...",
  "keyId": "https://vault/keys/ledger-signing/version",
  "signature": "base64url-signature",
  "acceptedAt": "2026-12-12T15:30:01Z"
}
```

Store the original signed record or its full signed payload inside the checkpoint, not only its hash. That data lets an auditor inspect historical records without MongoDB.

Each checkpoint tracks two hashes. `recordHash` is the hash of the original ledger record. `checkpointHash` is the hash of the checkpoint representation.

```text
Checkpoint 1041
       |
       v
Checkpoint 1042
       |
       v
Checkpoint 1043
```

Each checkpoint commits to the checkpoint before it. The original ledger chain and the checkpoint chain link the same history independently.

### Blob creation and cursor storage

Create every checkpoint blob conditionally with this HTTP header:

```text
If-None-Match: *
```

This header prevents an accidental overwrite of an existing checkpoint. Enable a locked immutability policy based on time on the storage container. Give the identity of the receiver permission to create blobs, and give the identity of the application no access to this storage account.

Store the mutable cursor (a saved pointer to the latest accepted record) of the receiver separately from the immutable checkpoint objects. The cursor is a recoverable optimization, not the source of truth. Suppose the receiver crashes after creating a checkpoint and before updating its cursor. It must recover by reading the existing checkpoint and recognizing an identical retry.

## 7. Processing algorithm

Run the steps below for every event that arrives from Dapr. Keep the order exact so no unapproved record reaches Blob Storage. Each failure branch stops processing before the receiver advances its state.

```text
HandleLedgerEvent(event):

    1. Validate event schema
       - Supported event version
       - Valid ledger ID
       - Valid sequence
       - Required fields present

    2. Load receiver state
       - Last accepted sequence
       - Last accepted record hash
       - Last checkpoint hash

    3. Check sequence

       If event.sequence <= lastSequence:
           Load existing checkpoint

           If identical:
               Return success (duplicate)

           Otherwise:
               Raise integrity incident
               Reject event

       If event.sequence != lastSequence + 1:
           Return retryable failure (gap)

    4. Verify signing key
       - Resolve approved key ID
       - Load cached public key

    5. Recalculate record hash

       If calculatedHash != event.recordHash:
           Raise integrity incident
           Reject event

    6. Verify signature

       If signature invalid:
           Raise integrity incident
           Reject event

    7. Verify hash chain

       If event.previousHash != lastRecordHash:
           Raise integrity incident
           Reject event

    8. Construct checkpoint
       - Sequence
       - Record hash
       - Previous record hash
       - Previous checkpoint hash
       - Original signature and key ID
       - Canonical checkpoint hash

    9. Persist checkpoint
       - Deterministic blob name
       - Conditional create
       - Immutable retention

    10. Advance receiver state
        - Update last sequence
        - Update last record hash
        - Update last checkpoint hash

    11. Acknowledge Dapr message
```

### Atomicity and crash recovery

Blob Storage does not provide a transaction with atomicity (two actions completing together or not at all) across checkpoint creation and cursor updates. Make the immutable checkpoint the source of truth to handle crashes safely.

Handle each crash point as follows:

- Crash before blob creation: Retry the event normally.
- Crash after blob creation and before cursor update: Detect the existing identical checkpoint and advance the cursor.
- Crash after cursor update and before message acknowledgment: Recognize the duplicate and acknowledge the message.

This recovery flow achieves effectively-once checkpoint creation even with at-least-once message delivery.

### Multiple receiver instances

Run one receiver instance at first. Still implement concurrency protection in the receiver. A deployment restart or a scaling configuration change must not let two instances advance the same ledger at the same time.

Coordinate ownership on the state object of the receiver. Use a Blob lease (a temporary lock held by one active instance) or conditional ETag updates. Do not assume that setting replicas to one prevents concurrent runs. A rolling restart or scaling change can start a second instance.

## 8. Existing publication flag

Keep the existing publication flag on each ledger record. That flag is not signed and is exempt from the no-update rule. It works as an operational delivery mechanism outside the cryptographic ledger.

```text
Ledger record:
    |
    +-- Immutable signed content
    |
    +-- published = false
              |
              v
         Dapr publisher
              |
              v
         Durable event
              |
              v
         published = true
```

Two rules govern the publication flag. First, set `published = true` only after durable publication succeeds, not after an attempt. Second, retry unpublished records reliably after failures and restarts.

If the application crashes after publishing an event and before setting the flag, the application publishes the event again. The receiver must therefore be idempotent (safe to run more than once).

Because the application controls the publication flag, a compromised application can suppress publication. The receiver never learns about an event that never arrives. Durable pub/sub protects against delivery failures, not against a malicious publisher that withholds events.

Keep periodic reconciliation (comparing two records to find missing items) against off-site backups even when normal checkpoint creation is event-driven.

## 9. Permissions and identity separation

Create three separate identities: the ledger application, the receiver, and the auditor. Assign permissions according to this table:

| Permission | Ledger app | Receiver | Auditor |
| --- | --- | --- | --- |
| MongoDB read/write | Yes | No | Read-only if needed |
| Key Vault sign | Yes | No | No |
| Key Vault public key read | Optional | Yes | Yes |
| Dapr publish | Yes | No | No |
| Dapr subscribe | No | Yes | No |
| Blob checkpoint create | No | Yes | No |
| Blob checkpoint read | No | Yes | Yes |
| Blob delete | No | No | No |
| Change retention policy | No | No | No |

Apply these six rules to the identity of the receiver:

- Use a dedicated managed identity.
- Grant only the required Dapr subscription access.
- Grant access to read public keys from the approved Key Vault.
- Grant write access to the checkpoint container.
- Keep administration of the storage account separate.
- Block the application identity from impersonating the receiver.

The built-in Blob Data Contributor role in Azure can include more permissions than the receiver needs. Use a narrow custom role if practical. Rely on the locked immutability policy as a second safeguard.

## 10. Monitoring and failure handling

The receiver must separate operational failures from security failures. Operational failures are temporary and recover through retries. Security failures indicate tampering or misconfiguration and require immediate human review.

Treat these five events as operational conditions:

- Duplicate event.
- Temporary outage of Blob Storage.
- Temporary failure to read a public key from Key Vault.
- Receiver restart.
- Retry after a transient Dapr delivery failure.

For transient failures, retry with backoff (increasing wait times between retries).

Treat these six events as security incident conditions:

- Invalid signature.
- Unexpected previous hash.
- Different content for an existing sequence.
- Unknown signing key.
- Unexpected sequence rollback.
- Attempt to replace an existing checkpoint.

When a security incident happens, follow these five steps:

1. Record the offending event and the reason in a separate security log.
2. Alert operators immediately.
3. Preserve the message for investigation.
4. Stop advancing the affected ledger.
5. Do not reset receiver state automatically or accept a replacement chain.

Expose a health endpoint and six metrics from the receiver:

- Last accepted sequence.
- Last accepted timestamp.
- Current checkpoint head.
- Number of pending events.
- Number of failed signature and chain tests.
- Time since the last successful checkpoint.

Alert operators if no new checkpoint arrives within the expected publication interval. This alert catches silent publisher failures in addition to invalid messages.

## 11. Recovery and disaster scenarios

Test every scenario in the table below before marking the implementation complete. Each test proves that the receiver protects the chain under faults and attacks.

| Scenario | Expected behavior |
| --- | --- |
| Receiver restarts | Recover the last accepted checkpoint. |
| Duplicate event | Accept as a harmless duplicate. |
| Events arrive out of order | Wait for the missing sequence. |
| Blob Storage is temporarily unavailable | Retry without acknowledging the message. |
| Crash after blob write | Recover from the existing checkpoint. |
| Application publishes an invalid signature | Reject and alert. |
| Application republishes an old record | Detect the replay. |
| Application rewrites a historical record | Detect the mismatch against the existing checkpoint. |
| Application loses its database | Restore the database and compare it against the checkpoint history. |
| Signing key rotates | Accept the authorized new version and keep old public keys. |
| Receiver loses local state | Rebuild state from immutable checkpoints. |

Run a full periodic audit of all checkpoint objects. Do not rely only on incremental tests during event processing.

## 12. Testing strategy

Write automated tests for all 16 cases below before production deployment. Run this suite in continuous integration on every change to the receiver. Each test covers one failure or security boundary from this design.

- [ ] Accept a valid record with a valid signature.
- [ ] Reject an invalid signature.
- [ ] Reject a record whose hash does not match its payload.
- [ ] Reject a record whose previous hash does not match receiver state.
- [ ] Accept an identical duplicate event idempotently.
- [ ] Raise an incident for a duplicate sequence with different content.
- [ ] Wait instead of skipping a missing sequence.
- [ ] Reject an old sequence.
- [ ] Reject an unknown key version.
- [ ] Keep historical records provable after key rotation.
- [ ] Recover from Blob Storage checkpoints after a receiver restart.
- [ ] Recover after a crash between blob write and cursor update.
- [ ] Block the application identity from modifying checkpoint storage.
- [ ] Block overwrites of an existing immutable checkpoint.
- [ ] Keep history consistent after a publisher retry following a crash.
- [ ] Trigger an alert if the application stops publishing checkpoints.

## 13. Threat-model limitations

Suppose an attacker compromises the application and can still use its signing identity for Key Vault. The table below states which attacks this design stops.

| Attack | Protected |
| --- | --- |
| Rewrite an already checkpointed record | Yes |
| Re-sign the full historical chain | Yes |
| Delete historical MongoDB records | Yes, against checkpointed history |
| Replay an old signed event | Yes |
| Publish a different record at an existing sequence | Yes |
| Create and sign a fraudulent new transaction | No |
| Suppress publication of a new transaction | Not immediately |

The last two attacks require extra controls if they are in scope. If an attacker can invoke Key Vault, the attacker can create and sign a valid-looking next record. The receiver sees a valid signature and a valid continuation of the chain.

To stop fraudulent new transactions, add independent transaction authorization or a separate signing approval mechanism. Do not add that complexity unless your threat model requires it.

## 14. Implementation order

Build the receiver in seven incremental steps:

1. Define and freeze the event contract. Make sure that signed data includes `sequence`, `previousHash`, `ledgerId`, and the full record commitment.
2. Build the standalone receiver with signature tests, chain tests, and in-memory state. Test the full processing flow.
3. Add Blob Storage persistence with deterministic object names, conditional creation, and immutable retention.
4. Add crash recovery to restore the latest accepted sequence and hash from Blob Storage. Test interrupted writes.
5. Connect Dapr with a durable subscription, retries, duplicate handling, and gap handling.
6. Harden identities by giving the receiver its own managed identity and removing all application access to checkpoint storage.
7. Add monitoring alerts for missing checkpoints, failed tests, and suspicious replays.

## 15. Final architecture choices

The table below lists all architectural choices for this design without adding extra components.

| Decision | Choice |
| --- | --- |
| Receiver deployment | Separate container |
| Communication | Existing Dapr pub/sub |
| Database access | None |
| Signature testing | Local public-key testing |
| Key source | Existing Key Vault |
| Checkpoint granularity | Every ledger record |
| Checkpoint storage | Azure Blob Storage |
| Storage protection | Locked WORM retention |
| Checkpoint naming | Ledger ID and zero-padded sequence |
| Receiver state | Recoverable cursor in Blob Storage |
| Concurrency | Single active receiver with lease or ETag |
| Full audit | Periodic comparison against checkpoints and off-site backups |

Do not add a second signature to the checkpoint with another key. Another signing key adds administration work without improving this design. The original ledger signature already authenticates the record, and immutable storage with chained checkpoint hashes preserves the independent history.

The application writes the ledger. Key Vault signs the records. Dapr transports the events. The receiver witnesses the accepted history independently.
