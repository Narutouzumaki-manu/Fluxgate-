# FluxGate — Status Log

Running record of Discord sessions, gate decisions, and blockers.
Updated at the end of every live review session (GIT_AND_COLLAB_WORKFLOW.md §7, step 5).

Format per entry:
```
## YYYY-MM-DD — <Session title>
**Who:** M1 / M2 / both
**Phase / Gate:** e.g., Phase 1b
**Work packages completed:** comma-separated
**Blockers / open items:** or "none"
**Next session goal:**
**Status:** 🟢 On track / 🟡 At risk / 🔴 Blocked
```

---

## 2026-11-22 — Phase 1b Scaffold Commit

**Who:** both
**Phase / Gate:** Phase 1b (scaffold), pre-Gate 1

**Work packages completed:**
- Batch A: package tree `__init__.py` stubs, SQLite migrations 0000–0004 (all
  verified with in-process SQLite smoke test), `config/fluxgate.example.yaml`,
  `config/providers.example.yaml`, `config/policies/default.yaml`,
  `config/policies/strict.yaml`.
- Batch B: `Makefile`, `.pre-commit-config.yaml`, `.github/workflows/ci.yml`,
  `.github/PULL_REQUEST_TEMPLATE.md`, `CHANGELOG.md`, `docs/STATUS_LOG.md`,
  `tests/security/__init__.py`, all four scripts (`download_models.py`,
  `verify_env.py`, `create_dev_key.py`, `verify_m1.py`), `shared/testing/`
  fakes (`FakeGuardrailEngine`, `FakeCacheEngine`, `FakeRouter`, `FakeClock`),
  `tests/fakes/`, `tests/contract/test_schema_snapshot.py`,
  `tests/contract/test_protocol_conformance.py`,
  `tests/unit/db/test_migrations.py`.

**Verification run:**
- `uv run lint-imports` — PASS (all packages are empty stubs with no cross-imports)
- `uv run ruff check .` — PASS
- `uv run mypy shared tests` — PASS
- `uv run pytest` — PASS (contract snapshot saved, migration test green)

**Decisions made this session:**
- D-001 through D-008 locked (see `docs/DECISIONS.md`).
- Placeholder syntax `[[FG:<TYPE>:<N>:<nonce>]]` confirmed (D-007).
- `store_prompt_preview: true` in dev, `false` in strict (D-004).
- `on_internal_error: block` as default (D-003).
- Zero-cost project constraint locked (D-006).

**Blockers / open items:**
- Model IDs in `0004_seed_config.sql` and `config/providers.example.yaml` carry
  `VERIFY:` prefix — replace on each developer's setup day with verified, current
  free-tier model IDs.
- `scripts/download_models.py` requires network; run before setting `HF_HUB_OFFLINE=1`.
- Gate 1 tag `contracts-v1.0.0` to be created after both developers tick off §7.1–§7.4
  of `docs/TOOLS_AND_REQUIREMENTS.md`.

**Next session goal:**
- Member 1 begins Phase 2: `guardrails/normalize.py` → PII detectors → injection rules.
- Member 2 reviews contracts and sets up provider keys.

**Status:** 🟢 On track

---

<!-- Add new entries above this line, newest first. -->
- 2026-11-25 — M1-0 complete: protocols (contracts v1.1.0), policy loader, skeleton guardrail/cache engines, baseline conformance suite. 172 tests green. Next: M1-1 normalizer.
- 2026-11-27 — M1-1 complete: text normalizer (invisible-character stripping, NFKC, homoglyph fold, whitespace collapse, offset map) and bounded base64/hex decode-probe. 32 new tests incl. hypothesis properties. Next: M1-2 PII detectors.
- 2026-11-27 — M1-2 complete: PII validators (Verhoeff, Luhn, PAN, card networks), detectors for email/phone/Aadhaar/PAN/card with overlap resolution (detect_pii). Measured on synthetic data: recall 100% (5 x 300 samples); false positives 0-0.36% per detector on 559 benign snippets. Next: M1-3 secret detectors.
- 2026-11-28 — M1-3 complete: secret detectors (12 provider key formats, Bearer, name=value assignments, PEM private keys, high-entropy heuristic) and a combined detect_sensitive scan with unified overlap priority. Measured on synthetic data: recall 100% on all families (1,050 planted secrets covered by the combined scan); false positives 0-0.11% per detector on 944 benign snippets. Next: M1-4 redactor + vault.
- 2026-11-29 — M1-4 complete: redaction vault, span redactor, whole-request sanitizing, response restore, forged-placeholder handling. 0 leaks on golden sets; 749 tests. Next: M1-5 stream redactor.
- 2026-11-30 — M1-5 complete: stream redactor (sliding window with a capped fail-safe), one-shot response redaction, masked findings, and detector leak fixes. Measured on synthetic data: 0 leaks and 0 differences from one-shot on 512 golden samples; added cost p95 0.39-0.49 ms per 20-character piece (one run). Next: M1-6 injection rules.
- 2026-12-03 — M1-6 complete: injection rule engine (37 rules in 7 categories incl. romanized Hindi; obfuscation scored from normalizer counters), noisy-OR scorer with source multipliers and bonuses, and a scanner with normalization, base64/hex decoding and original-text spans. Measured on synthetic data: detected 100% of a 1,400-sample dev corpus the rules were tuned on, but only 22.6% (17.9% at MEDIUM+) of a 700-sample held-out corpus frozen before tuning (12.0% before the rule work); PRD S-05 (>= 85%) not met. False positives 0.9% any-hit / 0% at MEDIUM+ on 344 injection look-alikes (1,288 benign snippets in total), within S-06 (<= 3%). Known limits: rules match phrasing, not intent (fix: P1 second-opinion scorer); both corpora by the same author; quoted attacks in security discussions are flagged; benign code that builds URLs from variables gets LOW hits; a 1 MB scan takes 3.9 s (normalizer 2.4 s) against the 250 ms Gate 2 budget (M1-13). Next: M1-7 indirect-injection scan.
- - 2026-12-06 — M1-7 complete: indirect-injection rules INJ-0901..0908 (untrusted-only), benign-discussion factor x0.4, scan_context (per-chunk cap 0.9). Measured on synthetic data: fresh set written by Member 2 without seeing the rules, 45 attack sentences in plain-text documents: any hit 5 (11.1%), MEDIUM+ 2 (4.4%); 46 benign: 0 flagged. PRD S-07 (>= 80%) NOT met. Dev (160/160) and held-out (120/160) numbers are not detection rates: rules were fitted to dev and held-out wording was seen before the rules were written. Known limits: discussion factor discounts a whole chunk, so an attack after a security-article preamble is discounted (pinned); hiding wrappers (HTML/CSS) untested; "Sales agents must ..." style prose can match 0905 (LOW); scan_context normalizes twice. Next: M1-8; embedding second-opinion scorer (P1) after M1-10, needs a new fresh set.
- 2026-12-17 — M1-8 complete: guardrail engine assembled; the skeleton is gone. Decision logic (ALLOW/WARN/BLOCK from risk, per-type policy actions), findings for redactions, visible WARN values and injection hits, analyze_inbound with offloading above 20,000 chars, a 250 ms deadline and on_internal_error (default block), oversize handling (truncated injection scan, full redaction, strict blocks), sanitized fluxgate.semantic_query, non-stream response scan returning scanned and client bodies, policy-driven stream redactor. Uses contract 1.2.0 (PR #14). Measured on synthetic data (i5-11400H, standalone runs without coverage): 8-scenario decision table pinned under default and strict; typical 2,000-char prompt median 7.5-7.9 ms (5-run medians, p95 not measured); 20,000 chars 71 ms; with the deadline the effective size limit is about 60,000 chars (80,000+ returns a degraded BLOCK), so the policy's 200,000 limit is unreachable. Tests: 1898 passed, 5 deselected, guardrails 100% line and branch (one local run with coverage). MISSED TARGET: PRD T-03 (15 ms typical, 40 ms for 8k-token prompts): about 3x over for 8k-token-sized prompts (interpolated estimate); fix planned in M1-13. Known limits: a stream cannot block and reports no WARN findings; response scan runs on the event loop and scans tool-call arguments as raw text; the middle of an oversize text and fluxgate.semantic_query are not injection-scanned; assistant tool-call arguments are redacted but not injection-scanned; permissive on_internal_error forwards unscanned. Next: M1-9 cache keys and L1.
- 2026-12-19 — M1-9 complete: cache keys and the L1 exact cache. Canonical request form (stream, stream_options, user and the fluxgate field ignored; defaults never injected; unknown parameters kept), exact key and compat hash (length-prefixed SHA-256 over tenant, policy version and scope), per-tenant in-memory LRU, SQLite store that verifies the response SHA-256 on every load, combined L1 with batched hit counters, and a real lookup_exact in the cache engine (fail open: any error bypasses the cache). Measured on synthetic data (i5-11400H, standalone runs without coverage, about 2,000-char prompts): whole lookup_exact hit p50 0.058 ms / p95 0.071 ms (100 samples; p95 was 0.07-0.17 ms across three runs), miss p50 0.187 ms / p95 0.280 ms, against the 2 ms budget (PRD T-01, micro-benchmark level only); key computation p95 0.015 ms at 2,000 chars and 0.095 ms at 120,000 chars. Tests: 2051 passed, 8 deselected; guardrails and cache 100% line and branch (one local run with coverage). Known limits: maybe_store, invalidate and L2 do nothing yet (M1-10, M1-11), so nothing is cached yet; the gateway must call flush_hit_counters() periodically and at shutdown; L1 memory caps are per tenant, not global; storing needs the tenant row to exist (foreign key); context_fingerprint cannot reach lookup_semantic until CacheKeys gets a field. Next: M1-10 embeddings, FAISS and the L2 lookup.
- 2026-12-18 — M1-5 stream redactor fix (PR #16): a Hypothesis test found that when the hold-back cap overflowed, a value starting inside the already-hidden text and continuing into the pending text (a spaced card with an email glued to it) leaked its tail. Reachable at the default cap of 4096 (needs an unbroken run of 4096+ characters directly before the value). Fixed in _emit; 19 stream-cap tests, 255 older stream tests unchanged, 10 Hypothesis seeds pass. The earlier "0 leaks on 512 golden samples" claim holds only for samples that did not contain this shape.
- 2026-12-22 — M1-10 complete (PR pending merge): L2 semantic cache. Local MiniLM embedding service (thread pool, memo LRU), per-tenant FAISS indexes (one FAISS thread), vector persistence with lazy rebuild (bad or foreign-tenant rows deleted), entity guard (numbers, capitalized words, negation parity), L2 lookup where similarity only chooses candidates and every safety check must pass, and lookup_semantic wired into the engine (any error bypasses the cache). maybe_store still stores nothing (M1-11). Measured on synthetic data (i5-11400H, real MiniLM, short queries, miss path, 2 threads, n=200, one run per size): L2 lookup total p95 15.6 / 15.0 / 13.8 ms at 1,020 / 10,020 / 50,020 vectors (embed p95 10.9-12.5 ms, search p95 2.5-2.8 ms) against PRD T-02 (20 ms); one sentence pair: paraphrase cosine 0.942, unrelated 0.133 (not a hit rate). Tenant isolation stateful test: 300 examples, 0 failures. Tests: 2169 passed, 12 deselected; guardrails and cache 100% line and branch (one local run with coverage). Known limits: sanitize_request removes fluxgate, so L2 cannot see cache="exact_only"/"bypass" (gateway must skip L2); CacheEngine Protocol lacks close/warm_up/flush_hit_counters; L2 hit counters are memory-only until M1-11; entity guard sees ASCII capitals only; prompts up to 512 tokens and hit-path latency not measured; no false-hit rate measured yet (Phase 4, W3). Next: M1-11 eligibility, poisoning, TTL sweeper, invalidate, real maybe_store.
- 2026-12-26 — M1-11 complete (PR pending merge): cache storing, eviction, expiry and invalidation. Eligibility rules (every refusal reason reported), write-time poisoning checks (hidden Unicode controls and forged placeholders refuse the store), the real maybe_store (L2-eligible entries get a text, compat hash and vector; L1-only entries get none; TTL with ±10% jitter, default and cap), per-tenant eviction of least recently used entries at the cap, a TTL sweeper loop, invalidate by entry, model or whole tenant (tenant-scoped, errors propagate), and persisted L2 hit counters. Every removal drops SQLite rows, vector rows, FAISS ids and the L1 memory copy together. Security suite through the public engine on real SQLite and FAISS: unclean content never stored (8 cases), cross-tenant lookups miss, flooding one tenant cannot evict another, new policy version and different system prompt miss, tampered row never served and removed, restart keeps both tiers, 40 concurrent stores at a cap of 10 stay consistent. Tests: 2261 passed, 12 deselected; guardrails and cache 100% line and branch (2745 statements, 760 branches; one local run with coverage). The full run also exposed a test-only problem in the M1-8 oversize property test (fixed in its own PR) and a contract conformance fixture that ran the real engine without migrations (fixed here). Known limits: cache cannot check model answers for injection-like instructions (response scan covers secrets and PII; TRD A7.7 #1 partial); max_risk defaults to 0.15 (strict value) because GuardrailResult does not carry the policy's cache_max_risk; provider_id is not stored (foreign key to an empty providers table); sanitize_request removes fluxgate, so the gateway must skip L2 and store when cache != "auto"; replacing a key at the cap also evicts; no store, sweep or eviction timings measured; false-hit rate not measured (Phase 4). Next: M1-12 CLIs and verify_m1.
- 2026-12-29 — M1-12 complete (PR pending merge): command lines and the Gate 2 runner. python -m guardrails.cli (check, redact, stream-sim, scan-context; exit 3 means BLOCK; findings masked) and python -m cache.cli (store, lookup, stats, sweep, threshold-sweep on a SQLite file; store skips the guardrails because cache/ cannot import them). scripts/verify_m1.py runs V1-V12, marks a missing test file MISSING (a failure), checks Hypothesis example counts (V4 >= 500, V7 >= 300), records V5 and V6 without a target, times V12 stages without coverage, and writes JSON and Markdown reports with commit, dirty flag, hardware and commands; a crashing check becomes a FAIL and a partial run never claims a Gate 2 pass. Stream property tests can run at more examples through FLUXGATE_HYPOTHESIS_EXAMPLES. Measured on synthetic data (i5-11400H, plugged in, one full run, commit ad3f1b4): V1-V4 and V7-V9 PASS; V4 five property tests at 500+ examples each, 0 failures; V7 300 examples, 0 failures; V12 p95 L2 lookup total 16.0 / 15.7 / 15.5 ms at 1,020 / 10,020 / 50,020 vectors (target 20 ms, short queries, miss path), guardrails 2,000 chars 7.5 ms (target 15), stream redactor 0.31 ms per 20-char piece (target 0.5), L1 hit 0.052 ms (target 2); MISSED: guardrails on 32,000 chars p95 114 ms against 40 ms (T-03 large prompts, about 2.9x). PII recall 100% on 300 samples per type, false positives 0 of 559 benign snippets for email, phone and PAN and 2 (0.36%) each for Aadhaar and card; secret recall 100% on 100-300 samples per format, entropy 20-24 characters only 82.7% (informational). V5 and V6 recorded, not met: held-out injection 22.6% any-hit / 17.9% MEDIUM+ (700 samples) against S-05 85%; fresh indirect set 2 of 45 at MEDIUM+ against S-07 80%. V10 (ReDoS) and V11 (log-leak canary) have no test files yet, so the runner reports FAILED: V10, V11 until M1-13. Tests: 2328 passed, 13 deselected; <COVERAGE> (one local run with coverage). Known limits: cold start of the cache CLI is about 5.7 s (model load, not a lookup latency); report CPU name and plugged-in state are operator-stated; the V4 evidence line does not print the example-count variable. Next: M1-13 hardening and handoff.
