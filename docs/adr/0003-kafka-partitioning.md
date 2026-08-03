# ADR 0003: Partition Kafka by endpoint ID

Status: accepted

## Context

Events for one receiver benefit from predictable transport order, while the platform must distribute different receivers across workers.

## Decision

Use endpoint UUID text as every Kafka record key. Kafka therefore maps one endpoint to one partition while distributing endpoints over the configured partition count.

## Rejected alternatives

Random keys maximize distribution but discard per-endpoint ordering. Tenant keys can create hot partitions for large tenants. Delivery IDs spread one endpoint across partitions and allow immediate reordering.

## Consequences

A very hot endpoint is bounded by one partition and can become a hotspot. Kafka ordering does not imply strict receiver completion order: workers are concurrent and scheduled retries can interleave with newer events.
