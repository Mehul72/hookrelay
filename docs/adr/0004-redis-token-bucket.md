# ADR 0004: Redis atomic token buckets

Status: accepted

## Context

Limits must hold across independent worker processes. Local counters are inconsistent and multi-command Redis read/modify/write sequences race.

## Decision

Use a Redis Lua script that refills and consumes a bucket atomically, with separate tenant and endpoint keys. Check tenant first, then endpoint. Treat Redis unavailability as a reschedule rather than fail-open delivery.

## Rejected alternatives

In-process limiters were rejected because each worker would have a separate budget. Fixed windows were rejected for boundary bursts. Redis `GET`/`SET` sequences were rejected because concurrency can overspend. Failing open was rejected because a control-plane outage would flood destinations.

## Consequences

Redis is on the delivery path and an outage increases latency. If the endpoint bucket rejects after tenant allowance, the tenant token is not refunded; this intentionally conservative accounting avoids a non-atomic compensation operation.
