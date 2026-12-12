# Plain-JSON Ledger Events with RFC 8785 (JCS) Canonicalization

All ledger-producing microservices publish one generic plain-JSON event (`LedgerEntryAppended`) to a single unified Dapr topic (`ledger-entries`), signing `entry` (`app_id`, `ledger_id`, `ledger_module_version`, `stream_key`, `version`, `actor`, `notes`, `timestamp`, `prev_hash`, `payload`) with `ES256` over the SHA-256 digest of its RFC 8785 (JCS) canonical form. This lets ordinary consumers parse events directly as plain JSON while guaranteeing identical, schema-agnostic cryptographic verification across languages (including IEEE 754 floats such as `100.0` vs `100`).

## Considered Options

- **Base64-wrapped signed JSON bytes (`entry_bytes_b64`)**: Eliminated canonicalization in the consumer, but forced every ordinary consumer on the unified topic to base64-decode payloads or required duplicating the payload in both plain JSON and base64 on the wire.
- **Naive `json.dumps(sort_keys=True)`**: Breaks cross-language verification whenever non-Python producers serialize floats, Unicode escapes, or whitespace differently from Python.
- **Separate domain topics (such as `config-changed`) alongside a dedicated checkpoint topic**: Forced dual-topic publishing and complicated the producer's single `published` outbox flag, while tying the ledger model to a single config domain.

## Consequences

- Every producer microservice and `ledger-checkpoint` must canonicalize `entry` with RFC 8785 (JCS) before computing `entry_hash` (`SHA-256`) and signing or verifying `ES256` (`IEEE P1363` 64-byte `(r || s)`).
- `actor` and `notes` are required top-level audit fields on every **Ledger Entry** (for human and system actions alike); domain-specific fields live in `entry.payload`.
- `event_id` is set to `entry_hash`, making publish retries deterministically identifiable across the broker and consumers.
- Domain-specific consumers (such as `ledger-chaos`) subscribe to `ledger-entries` with Dapr routing filters on `app_id` and `ledger_id` instead of a separate `config-changed` topic.
