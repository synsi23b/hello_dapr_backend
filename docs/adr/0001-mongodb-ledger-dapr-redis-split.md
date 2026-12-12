# MongoDB for Durable Ledger, Redis for Dapr Building Blocks

We store the append-only configuration ledger in MongoDB while backing Dapr's Pub/Sub and State Management building blocks with Redis. This keeps Dapr decoupled from the primary domain database so domain persistence, indexing, and direct tamper testing in MongoDB remain independent of Dapr's component storage layout.

## Considered Options

- **Dapr State Store backed by MongoDB**: Rejected because we want Dapr building blocks completely decoupled from the domain database, and `ledger-chaos` needs to mutate MongoDB ledger documents directly while snapshotting backups in a separate store.
- **MongoDB for everything (including Pub/Sub polling)**: Rejected because we want to exercise Dapr's native Pub/Sub and State Management sidecar APIs on their standard Redis backing store.
