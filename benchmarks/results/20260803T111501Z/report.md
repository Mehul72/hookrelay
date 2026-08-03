# HookRelay benchmark report

Median of three measured runs after warm-up. Zero means the metric does not apply to that profile.

| Profile | Ingest/s | Delivery/s | p50 ms | p95 ms | p99 ms | Success | Duplicate | Recovery ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| destination-failure | 476.8 | 8.8 | 45.07 | 47.91 | 47.97 | 0.00% | 66.67% | 0 |
| ingestion-only | 1888.2 | 0.0 | 6.81 | 41.62 | 44.09 | 0.00% | 0.00% | 0 |
| recovery | 736.0 | 0.0 | 37.03 | 40.21 | 41.25 | 0.00% | 0.00% | 0 |
| recovery-drain | 50.6 | 0.2 | 13.95 | 13.95 | 13.95 | 100.00% | 0.00% | 8063 |
| success-e2e | 1173.7 | 163.9 | 11.46 | 46.38 | 47.25 | 100.00% | 0.00% | 0 |

Configuration: 1 API instance, 2 outbox publishers, 2 delivery workers × 32 concurrent handlers, 12 Kafka partitions, 1 KiB payload, no explicit Compose CPU/memory limits. Duplicate rate counts receiver requests after the first request for a delivery ID, including configured retries. See machine files and raw JSON beside this report.
