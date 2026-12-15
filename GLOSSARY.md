# Ledger Platform

Tamper-evident, append-only microservice audit ledgers paired with an independent WORM witness that stores immutable checkpoints.

## Core Ledger

**App ID**:
The Dapr application identity of a producing microservice that owns one or more **Ledger IDs** and signs them with its **Signing Key**.
_Avoid_: service name, producer

**Ledger ID**:
A logical ledger owned by an **App ID** whose **Ledger Streams** are witnessed independently.
_Avoid_: config ledger, collection

**Ledger Stream**:
An independent, append-only sequence of versioned **Ledger Entries** scoped to an **App ID**, **Ledger ID**, and stream key.
_Avoid_: sequence, track

**Ledger Entry**:
An immutable, versioned, hash-chained, cryptographically signed audit entry appended to a **Ledger Stream** with a required **Actor** and **Notes**.
_Avoid_: ledger record, config record, document

**Actor**:
The verified identity (human or system) that authored a **Ledger Entry**, required on every entry.
_Avoid_: user, caller

**Notes**:
The required reason (supplied by a human or system) explaining why a **Ledger Entry** was appended, required on every entry.
_Avoid_: comment, message

**Signing Key**:
A versioned asymmetric key bound to one **App ID** and explicitly authorized to sign **Ledger Entries** across all **Ledger IDs** owned by that **App ID**.
_Avoid_: key, key ID

**Chain Verification**:
A full replay of a **Ledger Stream**'s **Ledger Entries** to confirm version continuity, `prev_hash` links, schema validity, `entry_hash`, and signature.
_Avoid_: audit, validation

**Tamper Reason**:
A machine-readable code emitted by **Chain Verification** when a **Ledger Entry** fails an integrity check.
_Avoid_: error, violation

## Checkpoint Witness

**Checkpoint Receiver**:
The independent witness service (`ledger-checkpoint`) that verifies incoming **Ledger Entries** and writes **Checkpoints** to its own WORM storage.
_Avoid_: track writer, second ledger

**Checkpoint**:
An immutable, independently stored witness copy of a verified **Ledger Entry**, chained to its predecessor in WORM storage.
_Avoid_: backup, snapshot

**Security Incident**:
An integrity failure detected by the **Checkpoint Receiver** that halts the affected **Ledger Stream** until operator review.
_Avoid_: error, warning

## Time Tracker & Mirror

**Work Type**:
A named **Ledger Stream** in `time-tracker`'s `work_types` ledger whose **Ledger Entries** hold `{type, label, color}` definitions.

**Verified Day**:
A named **Ledger Stream** (keyed by `user`) in `time-tracker`'s `verified_days` ledger whose **Ledger Entries** hold `{user, entries}` tuples `(work_type, version, start_hour, end_hour)`.

**WorkType Mirror**:
The independent in-memory consumer (`worktype-mirror`) that subscribes to `ledger-entries`, verifies `work_types` events using `time-tracker`'s ES256 public key, and keeps the last-seen entry per stream key.
