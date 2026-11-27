# Changelog

All notable changes to SENTINELFORGE. One entry per merged PR, newest first.

## [Unreleased]

### Added

- PR-03 — Tor subsystem infrastructure and operations: containerized Alpine Tor service (`infra/tor/Dockerfile`, `torrc.template`, `entrypoint.sh`) running as non-root `tor` with `IsolateSOCKSAuth`, runtime `HashedControlPassword` generation into `/tmp/torrc`, and control-port `PROGRESS=100` healthcheck; `tor` service, `tor_data` volume, and `tor_net` bridge network in `infra/docker-compose.yml` (shared with `api` and `worker` only, no host ports published, `web` excluded); `TOR_ENABLED` and `TOR_HOST` in `.env.example`; Tor operations section (6.8) in `docs/runbook.md`.
- PR-02 — Data model and evidence storage: the 14-table PostgreSQL schema (tenant-scoped composite foreign keys, append-only and write-once triggers, evidence-span checks) created by Alembic revisions `0001`–`0008`; four MinIO buckets (`evidence`, `warc` and `screenshots` with object lock, `reports`) with the `MINIO_BUCKET_WARC`, `MINIO_BUCKET_SCREENSHOTS` and `MINIO_BUCKET_REPORTS` settings; the OpenSearch mappings in `infra/opensearch/mappings/`; TypeScript types and guards for the PR-02 closed sets and records in `@sentinelforge/shared-ts`; a "Data model & evidence storage" panel on the Overview dashboard showing the applied Alembic revision, the buckets and per-table row counts through the `/api/schema` proxy; ADR-002 and the PR-02 contract.
- PR-01 — Monorepo skeleton: pnpm workspace, FastAPI `apps/api`, Celery `apps/worker`, Next.js `apps/web`, shared schema packages, `infra/docker-compose.yml`, Makefile and Windows parity script, CI, PR template, ADR-001.
