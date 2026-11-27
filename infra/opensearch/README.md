# OpenSearch indices

SentinelForge keeps four search indices beside PostgreSQL. Postgres is the system of record; OpenSearch is a rebuildable projection of it, used for full-text search over fetched pages and for exact or suffix lookups on emails, domains, onion hosts and other indicators. Any index can be dropped and repopulated from Postgres and the evidence bucket without data loss.

| File | Index alias | What a document is |
|---|---|---|
| `mappings/raw_documents.json` | `sf-raw-documents` | One fetched page after secret redaction: metadata, the redacted text and the indicators extracted from it |
| `mappings/findings.json` | `sf-findings` | One exposure an analyst triages, such as a credential for a watched email appearing on a paste site |
| `mappings/breach_events.json` | `sf-breach-events` | One correlated breach or leak incident that groups findings and documents |
| `mappings/source_candidates.json` | `sf-source-candidates` | The search mirror of `SourceCandidate` from `packages/shared/schemas/source_registry.schema.json` |

Each file is a complete create-index body (`settings` + `mappings`) and can be sent unchanged with `PUT /<index>`. The four files share the same `analysis` block, so a field type such as "email" or "domain" behaves the same in every index.

## Mapping rules

Every mapping is `"dynamic": "strict"` at the root and on every object and nested field. A document with a field that is not in the mapping is rejected with `strict_dynamic_mapping_exception`. Without this, a typo or an unexpected key from a parser would silently create a new field and grow the mapping without limit. `date_detection` and `numeric_detection` are off for the same reason.

Nothing is stored without being indexed. No field uses `"enabled": false` or `"index": false`, and there is no opaque `raw`/`payload` object. The original bytes of a fetched page never go into OpenSearch: they live in the evidence bucket (`MINIO_BUCKET_EVIDENCE`), and `raw_documents` holds only a pointer (`storage.bucket`, `storage.object_key`), the `content_sha256` that proves which bytes they were, and the redacted, extracted `content_text`, which is fully indexed. A leaked secret is never indexed anywhere: `findings.secret.fingerprint_sha256` lets two findings about the same password be correlated without either holding it.

Every `keyword` has an `ignore_above`, so an oversize value is dropped from that one field and does not fail the whole document against Lucene's 32 KB term limit. URLs allow 2048 characters, emails 320 (RFC 5321) and hostnames 253 (RFC 1035). Scores in [0, 1] are `scaled_float` with a factor of 10000, which keeps four decimals and costs far less than a `double`. `index.mapping.total_fields.limit`, `depth.limit` and `nested_fields.limit` are set low as a second guard against mapping growth.

## Analyzers and normalizers

| Name | Kind | Used on | Behaviour |
|---|---|---|---|
| `lowercase_normalizer` | normalizer | every case-insensitive `keyword` (emails, domains, onion hosts, hashes, usernames, watch terms) | `lowercase` + `asciifolding`. `term` queries and aggregations become case-insensitive, and `Alice@Example.COM` and `alice@example.com` count as one value |
| `email_analyzer` | analyzer | `<email>.parts` | Keyword tokenizer, then `pattern_capture` emits the whole address, the local part and the domain: `Alice.Smith@Mail.Example.com` → `alice.smith@mail.example.com`, `alice.smith`, `mail.example.com` |
| `email_search_analyzer` | search analyzer | `<email>.parts` | Keeps the query as one token, so searching `alice` matches the local part but does not split the query itself |
| `domain_analyzer` | analyzer | `<domain>.tree`, `<onion>.tree` | Reversed `path_hierarchy` on `.`: `vpn.corp.example.com` → `vpn.corp.example.com`, `corp.example.com`, `example.com`, `com`. A trailing dot is stripped |
| `domain_search_analyzer` | search analyzer | `<domain>.tree`, `<onion>.tree` | Keeps the query whole, so `match example.com` finds every subdomain of `example.com` and nothing under `other.com` |
| `ioc_text_analyzer` | analyzer | `url.text`, `iocs.value.text`, `content_text.iocs`, `discovery_query` | `uax_url_email` tokenizer, so URLs and email addresses inside free text survive as single tokens |
| `content_analyzer` | analyzer | titles, summaries, `content_text`, `reasoning` | `standard` + `lowercase` + `asciifolding`; language-neutral, because leak sites mix languages in one page |

The email and domain analyzers also undo common defanging before they tokenize: `[.]`, `(.)` and `{.}` become `.`, `[at]`, `(at)` and `[@]` become `@`, and `hxxp` becomes `http`. Threat reports and forums write indicators that way, and a defanged copy should still match the clean one.

A field that holds an email, domain or onion host is a normalized `keyword` (exact match, aggregations, sorting) with a text sub-field for partial matches:

- `affected.emails: "alice@mail.example.com"` — exact address, any case.
- `affected.emails.parts: "alice"` — every address with that local part.
- `affected.email_domains.tree: "example.com"` — every address at `example.com` or any of its subdomains. Use the separate `*_email_domains` field for this, not `emails.parts`, which yields only the exact domain.
- `host.tree` / `onion_host.tree` — the same suffix match for hosts.

The domain tree also emits the bare TLD (`com`, `onion`), so a `match` on `com` matches every `.com` domain. The API must reject a domain filter with fewer than two labels before it reaches OpenSearch.

## Index lifecycle

Indices are versioned and reached through aliases, so a mapping change never needs an in-place edit, which OpenSearch does not allow for analyzers or field types anyway.

1. **Create.** Create the concrete index with a version suffix (`sf-findings-v1`) from the mapping file, then point the alias at it with `is_write_index: true`. Application code reads and writes only through the alias.
2. **Write.** Postgres is written first, in the same transaction as the domain change; an outbox row records the document to project. A worker drains the outbox into OpenSearch with `_bulk`, using the Postgres primary key as `_id`, so a retried write replaces the document instead of duplicating it.
3. **Change the mapping.** Bump `_meta.schema_version` in the file, create `sf-findings-v2`, `_reindex` from `v1` (or replay from Postgres when a field is derived differently), then swap the alias in one `_aliases` call that removes `v1` and adds `v2`. Delete `v1` once the swap is verified. Adding a new field is the only change that may go to the live index with `PUT /<alias>/_mapping`, and the file must be updated in the same change.
4. **Retain.** `findings`, `breach_events` and `source_candidates` are small and kept for as long as Postgres keeps their rows. `raw_documents` grows with every crawl; it should roll over by size or age (for example at 30 GB or 30 days) into `sf-raw-documents-v1-000001`, `-000002`, …, under an Index State Management policy that moves old indices to read-only and deletes them after the evidence retention period. Deleting a raw document index removes only search, never evidence: the bucket and Postgres still hold it.
5. **Rebuild.** Because every index is a projection, recovery after corruption or an analyzer bug is to create a fresh versioned index and replay from Postgres.

Settings default to one shard and one replica, which suits a few million documents per index. On a single-node cluster set `number_of_replicas` to `0` when the index is created; one replica cannot be allocated on a single node and leaves the cluster yellow. `raw_documents` refreshes every 30 s because it is written in bulk by crawlers and nobody waits for a page to become searchable; the analyst-facing indices refresh every 5 s.

## Postgres FTS mirror for single-node deployments

A small deployment can run without OpenSearch. In that mode the API sends the same searches to Postgres, which has to reproduce the semantics above closely enough that a user sees the same results. Each OpenSearch construct maps to a Postgres one:

| OpenSearch | Postgres equivalent |
|---|---|
| `lowercase_normalizer` keyword | `citext` column, or a `text` column with an index on `lower(col)`; `unaccent()` stands in for `asciifolding` |
| `email_analyzer` (address, local part, domain) | Store the address lowercased and add generated columns `split_part(email, '@', 1)` and `split_part(email, '@', 2)`, each with a btree index |
| `domain_analyzer` (suffix match) | A btree index on `reverse(lower(domain))` with `text_pattern_ops`; `example.com` and its subdomains become `reverse(lower(domain)) = 'moc.elpmaxe' OR reverse(lower(domain)) LIKE 'moc.elpmaxe.%'`. Alternatively, a `text[]` of every suffix with a GIN index, which mirrors the token list exactly |
| Keyword arrays (`emails`, `domains`, `onion_hosts`, `hashes`) | `text[]` columns with GIN indexes and `@>` / `&&` queries, or a child table per indicator type when the arrays are large |
| `content_analyzer` text | A generated `tsvector` column with the `simple` configuration over `unaccent(title || ' ' || content_text)` and a GIN index. Use `simple`, not `english`: `content_analyzer` does no stemming or stop-word removal, and leak pages are multilingual |
| `ioc_text_analyzer` (URLs and emails as whole tokens) | Postgres's default parser already emits `url`, `host` and `email` tokens, so the same `simple` `tsvector` matches whole URLs and addresses; substring search on indicators uses `pg_trgm` GIN indexes |
| `nested` IOCs | A child table `(parent_id, type, value, first_seen_at, last_seen_at, confidence)` with a btree index on `(type, lower(value))` |
| `scaled_float` scores | `numeric(5,4)` with a `CHECK` between 0 and 1 |
| Defang char filters | Applied once in the ingestion code before the row is written, so both backends store the clean value |

The mirror trades relevance ranking and throughput for one fewer service: `ts_rank` is coarser than BM25, and a `tsvector` over the full `content_text` of millions of pages is slower than a dedicated cluster. Move to OpenSearch once raw documents outgrow what one Postgres node indexes comfortably. Because Postgres is the system of record in both modes, switching backends is a projection rebuild, not a migration.

## Checking a mapping

```bash
python -m json.tool infra/opensearch/mappings/findings.json > /dev/null

docker run -d --rm --name sf-os -p 127.0.0.1:19200:9200 \
  -e discovery.type=single-node -e DISABLE_SECURITY_PLUGIN=true -e DISABLE_INSTALL_DEMO_CONFIG=true \
  opensearchproject/opensearch:2.17.1
curl -s -XPUT localhost:19200/t-findings -H 'Content-Type: application/json' \
  --data-binary @infra/opensearch/mappings/findings.json
curl -s localhost:19200/t-findings/_analyze -H 'Content-Type: application/json' \
  -d '{"field":"affected.domains.tree","text":"vpn.corp.example.com"}'
docker stop sf-os
```
