# Design notes

Notes on the main trade-offs and where they are implemented.

## Why `FOR UPDATE SKIP LOCKED`?

**Decision:** publishers and schedulers need several active instances without two instances processing the same row or waiting in a convoy. Row locks establish ownership; `SKIP LOCKED` lets peers take different work immediately. **Rejected:** plain `FOR UPDATE` blocks behind one worker; `SELECT` then `UPDATE` contains a race; advisory locks create a second lock namespace. **Code:** `database.ClaimOutboxBatch` in `internal/database/outbox.go`; `database.EnqueueDueRetries` and the reclaim queries in `internal/database/deliveries.go`.

## Where do duplicates survive?

**Decision:** document and expose a stable delivery ID. Duplicates survive when Kafka has a publish but PostgreSQL lacks `published_at`, when a receiver acts before a worker records success, and when a slow request outlives its lease. **Rejected:** claiming exactly once, because none of these cross-system windows can be atomically closed. **Code:** `outbox.Publisher.PublishBatch`, `worker.Worker.deliver`, `database.ReclaimExpiredLeases`.

## Why full jitter rather than plain exponential backoff?

**Decision:** sample uniformly from zero to the capped exponential delay. A recovering destination then receives a spread of retries. **Rejected:** deterministic exponential backoff synchronizes every failure at powers-of-two boundaries and creates a thundering herd. Equal jitter was not needed because `Retry-After` supplies a floor when the receiver requires one. **Code:** `delivery.Backoff.Delay` and `NextAttemptAt` in `internal/delivery/backoff.go`.

## Why commit Kafka offsets after durable writes?

**Decision:** process a fetched batch, wait for every attempt/state transaction, then commit offsets. **Rejected:** auto-commit or pre-commit can acknowledge Kafka before PostgreSQL knows the result; a crash then silently loses an accepted delivery. **Code:** `worker.Worker.Run` in `internal/worker/worker.go` and the transaction in `database.CompleteAttempt`.

## What happens when Redis dies mid-delivery?

**Decision:** the worker releases its lease into `retry_scheduled` without counting an HTTP attempt. **Rejected:** fail open, because a Redis outage could remove every tenant/endpoint protection simultaneously; dead-lettering, because Redis recovery makes the failure transient. **Code:** the `rlErr` branch in `worker.Worker.deliver` and `database.ReleaseClaim`.

## Why poll the retry scheduler rather than sleep?

**Decision:** store `next_attempt_at` durably and scan its partial index. **Rejected:** one timer/goroutine per retry consumes memory during outages, disappears on restart, and binds work to one process. **Code:** `scheduler.Scheduler.Run`, `database.EnqueueDueRetries`, and `deliveries_due_retries_idx`.

## Why do retries go through the outbox?

**Decision:** scheduler state change and retry message creation are one PostgreSQL transaction; only the publisher talks to Kafka. **Rejected:** update state then publish can crash after the state change and permanently lose the retry; publish then update can repeatedly duplicate it. **Code:** `database.EnqueueDueRetries` and unique `outbox.dedup_key`.

## How can lease expiry itself duplicate delivery?

**Decision:** reclaim expired `delivering` rows so dead workers cannot strand work, and fence the original owner using `lease_owner` on completion. **Trade-off:** a slow worker can still have an HTTP request in flight when a replacement sends; both carry the same delivery ID. **Rejected:** never reclaiming violates liveness; assuming timeout implies the request never reached the receiver is unsafe. **Code:** `database.ReclaimExpiredLeases`, guarded `database.CompleteAttempt`, and request context in `worker.processRecord`.

## Why hash the full idempotent request?

**Decision:** store a deterministic length-delimited fingerprint of endpoint, event type and raw payload bytes beside the key. **Rejected:** returning the row solely by key could silently claim that changed content was accepted. **Code:** `api.requestHash`, `database.lookupIdempotent`, and the tenant/key unique index.

## Why encrypt signing secrets instead of hashing them?

**Decision:** AES-256-GCM under an environment master key. Workers must recover the original secret to compute HMAC, so a one-way hash cannot serve. **Rejected:** plaintext storage magnifies a database leak; per-row external KMS calls are outside this reduced build. **Code:** `security.Cipher` in `internal/security/crypto.go` and the worker decrypt/zero path.

## Why validate destination IPs at send time and after redirects?

**Decision:** endpoint URLs are untrusted and may change after registration. Validate scheme/credentials/host at registration and send, use a guarded dialer for resolved IPs, and re-run redirect policy. **Rejected:** registration-only validation permits later endpoint changes and redirect pivots into metadata/private networks. **Code:** `security.Policy.ValidateURL`, `NewClient`, and `guardedDialContext` in `internal/security/transport.go`.
