# Independent WORM Checkpoint Receiver with Broker-Agnostic Ordering

We introduce a dedicated `ledger-checkpoint` FastAPI + Dapr service that owns a separate two-container Azure Blob Storage account (`checkpoints` under locked time-based WORM retention, and `receiver-state` for mutable cursors and incidents) with zero MongoDB access and subscribe-only Dapr permissions. Ordering and version-gap handling stay broker-agnostic inside `ledger-checkpoint` via Dapr `RETRY` and `resiliency.yaml` exponential backoff so the same code runs on `pubsub.redis` locally (with Azurite) and Azure Service Bus Standard (`pubsub.azure.servicebus.topics`) in Azure.

## Considered Options

- **Blob-backed pending buffer for out-of-order versions**: Avoided Service Bus DLQ exhaustion during producer retry windows, but added extra state management, cleanup, and replay logic that Dapr Resiliency backoff + Azure Service Bus `lockDurationInSec` / `lockRenewalInSec` / `maxDeliveryCount` already cover.
- **Azure Service Bus scheduled re-enqueue (`ScheduledEnqueueTimeUtc`)**: Allowed broker-level snoozing, but required granting `ledger-checkpoint` Dapr publish permissions (breaking subscribe-only least privilege) and is unsupported on local Redis Pub/Sub.
- **Relying on Azure Service Bus Sessions for correctness**: Couples correctness to a single broker feature unavailable on local `pubsub.redis`; sessions remain an optional delivery optimization only.
- **Global monotonic sequence per microservice**: Serializes all writes in a service's database into one contention bottleneck and prevents isolating an incident to one stream; per-`(app_id, ledger_id, stream_key)` chains scale independently and halt only the affected stream on a **Security Incident**.

## Consequences

- Each **App ID** uses one **Signing Key** across all **Ledger IDs** it owns; in Azure, `ledger-checkpoint` enforces an explicit allowlist mapping each `app_id` to its allowed `ledger_id`s and approved Key Vault key versions, while local dev uses a single shared local PEM key.
- Empty **Ledger Streams** anchor on the first valid signed version received (recording `start_version`) to ease onboarding existing systems, with optional per-stream `expected_start_version` pinning when strict genesis enforcement is needed.
- Checkpoint blobs live at `{app_id}/{ledger_id}/{stream_key}/{version:010d}.json` written conditionally with `If-None-Match: *`; stream cursors live at `cursors/{app_id}/{ledger_id}/{stream_key}.json` updated with conditional ETag (`If-Match`) for single-writer safety.
- Read-only inspection endpoints (`/checkpoints/*`, `/incidents`, `/metrics`) use `AUTH_MODE=local|entra` Bearer JWT; reconciliation against MongoDB remains external to `ledger-checkpoint`.
