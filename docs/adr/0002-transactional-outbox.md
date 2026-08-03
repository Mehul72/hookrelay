# ADR 0002: PostgreSQL transactional outbox

Status: accepted

## Context

Writing an event to PostgreSQL and then publishing Kafka as separate operations has two crash windows: committed event/no message, or message/no committed event.

## Decision

Insert event, delivery, and initial outbox row in one PostgreSQL transaction. Retry scheduling and replay also write state plus a unique outbox record in one transaction. Concurrent publishers claim rows using `FOR UPDATE SKIP LOCKED`, hold locks through synchronous Kafka acknowledgement, and only then set `published_at` and commit.

## Rejected alternatives

Direct API/scheduler Kafka publishing was rejected because it loses work across crashes. Distributed transactions were rejected due to operational complexity and lack of a transaction spanning arbitrary receivers. PostgreSQL-only queues were rejected because Kafka consumer groups and endpoint-key partitioning are explicit platform requirements.

## Consequences

Kafka acknowledgement followed by a publisher crash before the database commit can republish. Downstream delivery claims absorb that duplicate. Outbox retention requires periodic pruning.
