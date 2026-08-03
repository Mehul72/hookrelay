# Project summary

- Built a multi-tenant Go webhook platform with PostgreSQL transactional outbox, endpoint-keyed Kafka transport, atomic worker leases, durable full-jitter retries, Redis Lua token buckets, HMAC signing, dead letters, and replay; verified the full API-to-signed-receiver path on real containers.
- Designed and fault-tested at-least-once delivery across worker crash windows, lease expiry, duplicate claims, Kafka outage, and Redis/PostgreSQL unavailability, preserving unpublished work and fencing stale workers rather than claiming exactly-once behavior.
- Measured a median **1,888 events/s** ingestion-only and **1,174 events/s ingestion / 164 deliveries/s** successful end-to-end on Docker Desktop (Apple M5 Pro, 1 KiB payload, three runs after warm-up), retaining raw runs and machine metadata.
