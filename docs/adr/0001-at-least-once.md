# ADR 0001: At-least-once delivery

Status: accepted

## Context

PostgreSQL, Kafka, a worker, and an arbitrary HTTP receiver cannot participate in one practical atomic commit. In particular, no worker can know whether a receiver applied a side effect when the connection disappears or the worker dies immediately after the response.

## Decision

Offer at-least-once delivery. Give every logical delivery a stable UUID, put it in `X-HookRelay-Delivery-ID`, atomically claim deliveries internally, and require receivers to deduplicate that ID before side effects. API idempotency prevents duplicate event creation but does not change delivery semantics.

## Rejected alternative

“Exactly once” was rejected because it would be a misleading marketing claim without receiver participation. At-most-once was rejected because committing Kafka before the durable result can silently lose accepted events.

## Consequences

No accepted committed event is intentionally discarded during a retryable platform failure. A crash after the receiver acts but before PostgreSQL records success, or premature lease reclamation, can produce duplicate HTTP requests.
