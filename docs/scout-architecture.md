# Scout: AI-assisted source discovery

Scout finds places where an authorized organization's own assets — its domains, employee email addresses and declared keywords — are being leaked or discussed, and proposes them as monitoring sources. It is a defensive component. It never buys data, never authenticates to a source with credentials it does not own, never posts, never interacts with sellers, and never attempts account takeover or any other offensive action. It only reads publicly reachable pages and records what it found, with evidence, for a human to review.

The contract for everything Scout produces is `packages/shared/schemas/source_registry.schema.json`. Nothing reaches the database, the crawler or the UI without validating against it.

## Roles and boundaries

| Component | Owner PR | Responsibility |
|---|---|---|
| Scout LLM role (`LLM_SCOUT_*`) | PR-01 contract, later PRs wire it | Proposes queries and writes the `reasoning` for each candidate. Never fetches anything itself. |
| Discovery workers | PR-03 / PR-06 | Execute search-grounded queries and Tor link-graph crawls on Scout's behalf, under the network policy below. |
| Scorer | PR-06 | Computes the three signals and `composite_score` deterministically; the model does not set scores. |
| Review queue (UI + API) | later surface PR | The human-approval gate that turns a `SourceCandidate` into a `SourceRegistryEntry`. |
| Tor subsystem | PR-03 | Circuit isolation, health tracking, backoff. |

The split matters for audit: the model's contribution is text (queries and reasoning), the numbers come from code, and the decision comes from a person.

## The discovery loop

1. **Propose a monitoring query.** Scout receives the organization's watch terms (domains, email domains, keywords) and the current registry, and proposes a defensive query — for example a paste-site search for `"@example.com" password` or a forum search for the company's product name next to "leak" or "dump". Every query is checked against the watch-term list before execution: a query that does not contain at least one of the organization's own terms is rejected, so Scout cannot drift into monitoring third parties.
2. **Gather.** The query runs in one of two modes, and the candidate records which one in `discovered_via`:
   - `query` — search-grounded discovery over clearnet search engines and indexes, with the query stored verbatim in `discovery_query`.
   - `link_graph` — a bounded crawl outward from approved sources over Tor: links that appear on pages already in the registry become candidates. Depth is capped (two hops from an approved source), and the crawl fetches only pages, never forms or downloads.
   - `seed` — an operator-supplied starting point, such as a known HIBP-compatible feed or a local corpus.
3. **Capture evidence.** Each fetched page that justifies a candidate is stored in the evidence bucket (`MINIO_BUCKET_EVIDENCE`) with its hash and fetch metadata; the candidate carries the document ids in `evidence_doc_ids`. Evidence is redacted of matched secrets (passwords, tokens) before storage — the platform needs to know that a credential for `alice@example.com` appeared, not the credential itself.
4. **Score.** The scorer computes three signals in `[0, 1]`:
   - `watch_term_hit_rate` — the fraction of sampled pages from the source that mention at least one watch term, after de-duplication.
   - `freshness_score` — exponential decay on the age of the newest relevant post (half-life of 14 days by default), so a source that was active last year scores low.
   - `link_centrality_score` — normalized in-degree of the source in the link graph built from approved sources, so a hub that many known leak sites point to ranks above an isolated page.

   `composite_score = 0.5 · watch_term_hit_rate + 0.25 · freshness_score + 0.25 · link_centrality_score`. Relevance to the organization carries half the weight because a fresh, central source that never mentions the organization is not worth monitoring. The weights are configuration, not schema; the schema only fixes the range.
5. **Admit or drop.** `admission_threshold` is the constant `0.5`. A candidate below it is stored with `status` `discovered` or `rejected` and can never be approved; the schema enforces that `auto_scrape_eligible` is `false` and that `status` is not `approved` whenever `composite_score < 0.5`. A candidate at or above the threshold moves to `pending_review`.
6. **Human approval.** A reviewer sees the candidate's URL or handle, the three signals, the model's `reasoning` and the evidence documents, and approves, rejects or quarantines it. Only approval creates a `SourceRegistryEntry`, recording `approved_by` and `approved_at`, and only an approved candidate may have `auto_scrape_eligible: true` — the score makes a candidate reviewable, never crawlable on its own. `quarantined` is for a candidate that looks relevant but raises a concern (illegal content, a source that requires interaction to read); it is held out of crawling and out of the link graph.
7. **Feed back.** Approved entries become new roots for the link-graph crawl, and their observed hit rates feed the next round of query proposals.

## Tor: per-source circuit isolation and dead-node backoff

This section is the design for PR-03 (Tor subsystem) and PR-06 (crawler). The relevant settings already exist in `.env.example`: `TOR_SOCKS_PORT`, `TOR_CONTROL_PORT`, `TOR_CONTROL_PASSWORD`, `TOR_MAX_CIRCUITS_PER_SOURCE` and `TOR_CIRCUIT_COOLDOWN_SECONDS`.

**Isolation.** Every source reached over Tor gets its own circuits, never shared with another source. The crawler sets SOCKS credentials to `sf:<registry_entry_id>` (or `sf:<candidate_id>` during discovery); with `IsolateSOCKSAuth` enabled on the SocksPort, Tor builds a distinct circuit per credential pair. This keeps one source from correlating SentinelForge's traffic with another's and confines a malicious or unhealthy exit or rendezvous path to one source. The schema makes `tor_circuit_isolation_required` mandatory (`true`) for every `tor_onion` candidate and entry.

**Circuit budget.** `max_circuits_per_source` on the registry entry caps concurrent circuits per source; it defaults to `TOR_MAX_CIRCUITS_PER_SOURCE` (3), the schema bounds it to 8, and it is `0` for Telegram and local sources, which do not use Tor. `politeness_delay_seconds` is the minimum gap between two requests to the same source regardless of how many circuits it has, so more circuits buy resilience, not speed.

**Health and backoff.** The Tor subsystem tracks failures per source, not globally:

- A timeout, a SOCKS failure (`0x04` host unreachable, `0x06` TTL expired) or a rendezvous failure marks the current circuit dead. The crawler rotates a generation suffix on that source's SOCKS credential (`sf:<id>:<generation>`), which forces a fresh circuit for that source alone — `SIGNAL NEWNYM` is not used, because it renews circuits for every source at once — and waits at least `TOR_CIRCUIT_COOLDOWN_SECONDS` before using a new one.
- Consecutive failures back off exponentially with full jitter: `delay = random(0, min(cap, cooldown · 2^n))`, with a cap of six hours. One success resets `n`.
- After a source fails for 24 hours of attempts, its entry is set `enabled: false` and surfaced to a reviewer rather than retried forever. Onion services move or vanish often; a dead source should leave the crawl, not consume circuits.
- Relays that appear in repeated failures across several sources are recorded and excluded with `ExcludeNodes` until a periodic review clears them; this is the only global state, and it never contains a source's identity.

## Clearnet fallback policy

`clearnet_fallback_allowed` governs whether a source that is normally fetched through Tor may be fetched directly when Tor is unavailable for it. The rules:

- It is only meaningful for `clearnet` sources. The schema forces it to `false` for `tor_onion` (an onion service has no clearnet address), `telegram_mtproto` and `local`.
- It defaults to `false` even for clearnet sources and is set per source by a reviewer. Fetching directly exposes the platform's egress address to the source, which is acceptable for a public paste site and not for a forum whose operators watch who reads them.
- When allowed, fallback triggers only after the Tor backoff for that source has reached its cap, it applies to read-only `GET` requests, and every fallback fetch is logged with the reason so the reviewer can see how often the source was reached without Tor.
- Fallback never applies during discovery. A candidate that cannot be reached over Tor is simply not scored this round.

## Auditability and provenance

The design assumes every record will be questioned later — by a reviewer, an auditor or the organization's legal team — and makes the answer reconstructible.

- **Schema validation at every boundary.** The model's output is parsed into a `SourceCandidate` and validated against `source_registry.schema.json` before it is stored; an invalid output is rejected and logged, never repaired silently. `additionalProperties: false` everywhere means the model cannot smuggle extra fields into the record. The API validates again on write, and the frontend consumes types generated from the same schema.
- **Invariants live in the schema, not only in code.** Score ranges, the constant threshold, "below 0.5 is never eligible", "only approved is eligible", "a query-discovered candidate carries its query" and the Tor isolation and fallback rules are all expressed as JSON Schema constraints, so any consumer — Python, TypeScript, an auditor with a validator — enforces the same rules.
- **Reasoning is mandatory and stored verbatim.** `reasoning` must be a non-empty, non-whitespace string. It is the model's explanation of why this source is relevant to this organization, and it sits beside the numbers that code computed, so a reviewer can see when the two disagree.
- **Evidence by reference.** `evidence_doc_ids` points into the evidence store, where each document has a content hash and fetch metadata (time, network tier, circuit credential, HTTP status). A score can be recomputed from its evidence.
- **Model provenance.** Each Scout call records the provider, model id and effort from the `LLM_SCOUT_*` settings, a hash of the prompt and of the response, and the fallback step taken if the primary provider failed (`LLM_FALLBACK_CHAIN`). This lives in the call log keyed by candidate id rather than on the candidate itself, so the schema stays stable when providers change.
- **Human decisions are attributed.** A registry entry cannot exist without `candidate_id`, `approved_by` and `approved_at`; status changes on a candidate are appended to an audit log, never overwritten.
- **Scope check is recorded.** The watch-term check from step 1 is logged with the query, so an auditor can confirm that every query that ran was about the organization's own assets.
