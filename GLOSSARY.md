# Config Ledger

Tamper-evident, append-only configuration store backed by MongoDB and Dapr Pub/Sub.

## Language

**Config Key**:
A named configuration stream whose state evolves through an append-only sequence of **Ledger Entries**.
_Avoid_: config name, key ID

**Ledger Entry**:
An immutable, versioned configuration snapshot bound to an **Actor**, **Notes**, `prev_hash`, `entry_hash`, and `ES256` signature, plus a non-signed `published` delivery flag.
_Avoid_: config record, document

**Actor**:
The verified identity extracted from a Bearer JWT that authored a **Ledger Entry**.
_Avoid_: user, caller

**Notes**:
The required human-supplied reason explaining why a **Ledger Entry** was appended, included in `entry_hash`.
_Avoid_: comment, message

**Chain Verification**:
A full replay of a **Config Key**'s **Ledger Entries** from `v1` to confirm version continuity, `prev_hash` links, schema validity, `entry_hash`, and signature.
_Avoid_: audit, validation

**Tamper Reason**:
A machine-readable code emitted by **Chain Verification** when an entry fails an integrity check.
_Avoid_: error, violation
