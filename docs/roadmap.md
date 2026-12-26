# ownercheck roadmap: missing features and improvements

The library, samples, SARIF output, `ownercheck-testgen`, GitHub Action, and measured
Phase 2 runs are in this repository. Maven Central is not published. Vertical
user-vs-admin checks and WebFlux remain v2.

Read these docs first:

| Doc | Purpose |
| --- | --- |
| [`how-it-works.md`](how-it-works.md) | Simple explanation of the problem, the solution, and the implementation, with diagrams |
| [`limitations.md`](limitations.md) | Exact boundaries and fail-safe behavior |
| [`benchmarks.md`](benchmarks.md) | Measured Phase 2 repository runs |
| [`code-check.md`](code-check.md) | Library security and readability review |
| this file | What to build next, and the coding-agent prompt |

This document lists what is still missing, what should be improved, and the order to
build it. A coding-agent prompt is included at the end so implementation can follow the
same contract.

## Build order

1. Keep the explainer docs, sample outcomes, and code-check bar intact.
2. Make real applications seedable and coverage-honest.
3. Run Phase 2 benchmarks on real repositories.
4. Generate regression tests for confirmed leaks.
5. Publish results in CI.
6. Widen the attack surface only after the current horizontal checks work on messy APIs.

## 0. Documentation and code quality already required

These are standing requirements for every later change.

| Priority | Item | Done when |
| --- | --- | --- |
| P0 | Keep [`how-it-works.md`](how-it-works.md) accurate | Diagrams and plain-language steps still match the code |
| P0 | Keep code simple to read | New behavior lands in the existing small classes, with clear names and tests |
| P0 | Keep report output safe | Every dynamic HTML/JSON value stays escaped |
| P0 | Re-check the library after security-sensitive changes | [`code-check.md`](code-check.md) is updated if a finding is fixed or a new risk appears |
| P1 | Add `LICENSE` | The repository can be published as open source |

## 1. Missing roadmap modules

These were specified in the original plan and are still absent.

| Priority | Feature | Why it matters |
| --- | --- | --- |
| P0 | Phase 2 benchmarks on 3 real Spring Boot repositories | Done: see [`benchmarks.md`](benchmarks.md). RealWorld Boot 2 did not run. |
| P0 | `ownercheck-testgen` | Partial: emits a standalone evidence-asserting JUnit scaffold per confirmed leak; live request replay is not generated |
| P0 | `github-action`, SARIF, and PR comments | Partial: SARIF writer, composite Action, and job summary are done; PR comment posting is not wired |
| P1 | Published Maven artifact and changelog | Changelog and LICENSE exist. Maven Central is not published; no signing, source/javadoc, or deploy workflow yet |

## 2. Library gaps that block real apps

Phase 1 works on simple DTOs. Production APIs usually fail here and land as `UNVERIFIED`.

| Priority | Feature | Current limit | What to build |
| --- | --- | --- | --- |
| P0 | Richer auto-seeding | Simple records/DTOs, field names only, no bean validation | Honor `@NotNull` / `@Size`, constructors, getters, Jackson naming, and enums beyond the first constant |
| P0 | Flexible id extraction | Only JSON `id`, `data.id`, or the `Location` last segment | Configurable id path, `uuid` / `orderId` keys, nested `data.item.id`, composite keys |
| P0 | Explicit attack payloads | PUT/PATCH bodies are synthesized, or the mutation is `UNVERIFIED` | `.attackBody(...)` / `@OwnerAttack` so developers can supply a valid mutation payload |
| P0 | Coverage failure gate | `failOnVulnerabilities` ignores `UNVERIFIED` | `.failOnUnverified(true)` and a CI summary of verified vs unverified |
| P1 | Direct seed verification | A `SeededResource` is trusted without a User A GET | Confirm the record exists and returns the canary as User A before attacking |
| P1 | POST creators with query params | Tier 2 cannot create if POST requires query parameters | Bind creator query params from config or parent seed values |
| P1 | Parent id in nested seed bodies | Parent id is only substituted into the path | Inject generated parent ids into Tier 1 nested payloads |
| P1 | Cleanup / isolation hooks | Mutations persist for the rest of the JVM | Optional `@Transactional` rollback, after-audit cleanup callback, or per-class unique data helpers |

## 3. Verification improvements

| Priority | Improvement | Problem today |
| --- | --- | --- |
| P1 | Canary match that survives JSON escaping and field transforms | Exact substring search misses encoded or reformatted values |
| P1 | Structured leak proof beyond one string field | A GET that returns User A data without the canary field is marked `SAFE` |
| P1 | Mutation observation when no sibling GET exists | PUT/PATCH/DELETE without GET on the same path becomes `UNVERIFIED` |
| P1 | Configurable denial statuses | Only 401/403/404 count as `SAFE`; 400/422 owner checks stay `UNVERIFIED` |
| P2 | Probe `PUBLIC_ALLOWED` routes | Allowlisted endpoints are never requested, so a mistaken allowlist hides a leak |
| P2 | Optional redirect following | 3xx responses stay `UNVERIFIED` even if the followed body would leak |
| P2 | Baseline field diff for ignored attacker canaries | If PUT ignores the injected field, other unauthorized field changes can be missed |

## 4. Broader BOLA coverage

Build these after seeding and verification work on real CRUD APIs.

- Attack POST endpoints that accept a foreign resource id.
- Detect IDs in JSON bodies and unregistered query parameters.
- Test collection lists such as `GET /api/orders` for cross-user rows.
- Add unauthenticated probes beside User A / User B.
- Add vertical checks: user vs admin, later in v2.
- Support WebFlux and `RouterFunction` apps after MVC is solid.

## 5. Developer experience

- Merge reports when several audit classes share a directory.
- Give each audit class a unique default report path.
- Add Spring Security helpers for `jwt()` and `user()`.
- Ship a Gradle snippet and a Boot test starter.
- Keep `@PublicEndpoint` usable from test scope only.
- Add discovery unit tests and planted PATCH / nested mutation samples.

## Suggested sequence

| Step | Work | Done when |
| --- | --- | --- |
| 0 | Docs and code-quality bar | `how-it-works.md`, `code-check.md`, escaped reports, and sample outcomes stay true |
| 1 | Seeding, id extraction, attack-body API, `failOnUnverified` | A typical CRUD app can verify most owner-scoped routes |
| 2 | Phase 2 on 3 open-source Spring Boot repos | Measured numbers are in `docs/benchmarks.md` |
| 3 | `ownercheck-testgen` | Partial: evidence-asserting scaffolds generated; wire to MockMvc before using as replay tests |
| 4 | GitHub Action, SARIF, PR comment | Partial: Action writes job summary from JSON report; PR comment posting not wired |
| 5 | Broader IDOR classes and isolation hooks | Done except automatic rollback; `.afterAudit(...)` remains the cleanup hook |

## Rules to keep

- Require canary or state-change proof before marking `VULNERABLE`.
- Report `UNVERIFIED` with the exact reason.
- Keep `ownercheck-core` free of Spring.
- Expand coverage only when the new check can still prove a real leak.
- Prefer simple, readable Java and JUnit 5 conventions.
- Escape every dynamic value written to HTML or JSON reports.
- Keep sample apps clearly marked as teaching code, including their demo tokens.
- Update `how-it-works.md` whenever the user-facing flow changes.

---

## Coding agent prompt

Copy the block below into a coding agent when implementing this roadmap. Work one step
at a time. Confirm the public API before writing implementation code.

```markdown
# Role & Objective
Act as a Principal Security Engineer and Senior Spring Boot Library Architect.
Improve **ownercheck**, the in-process JUnit 5 BOLA/IDOR test library in this
repository.

Read these files before changing code:
- `docs/how-it-works.md` — problem, solution, and implementation in plain language
- `docs/limitations.md` — current boundaries
- `docs/code-check.md` — library security and readability review
- `docs/roadmap.md` — this plan

Phase 1 already exists. Do not rewrite it. Extend it.

# Current state
- `ownercheck-core`: framework-free models, planner, verifier, JSON/HTML reports.
- `ownercheck-spring`: MockMvc discovery, identity hooks, three-tier seeding,
  JUnit 5 extension, fluent `OwnerCheck.with(mockMvc)` API.
- `samples/vulnerable-shop`: planted IDORs that must stay caught.
- `samples/secure-shop`: owner-checked routes plus one public catalog route;
  must stay at zero `VULNERABLE` findings.
- Run `mvn clean test` from the repository root. All existing tests must keep
  passing.

# Non-negotiable rules
1. Keep `ownercheck-core` completely free of Spring dependencies.
2. Mark a finding `VULNERABLE` only with proof: a User A canary leak, or an
   observed change to User A's resource after User B's mutation.
3. If a check cannot be trusted, report `UNVERIFIED` with the exact reason.
   Never silently skip an in-scope endpoint, and never fake a pass.
4. Favor simple, readable, idiomatic Java and JUnit 5 over clever abstractions.
   One class should keep one job. Prefer clear names over compact tricks.
5. For every design step, explain trade-offs briefly and confirm the public API
   surface before writing implementation code.
6. Keep the library safe:
   - escape every dynamic value written to HTML or JSON reports
   - parse untrusted JSON as a tree; do not enable default typing
   - do not add command execution, unsafe deserialization, or broad reflection
   - use reflection only for the developer's own test helpers and DTO metadata
   - keep sample tokens and sample auth clearly marked as demo-only
7. After any change to reports, seeding, reflection, or request execution,
   re-check the library and update `docs/code-check.md` if the findings change.
8. Update `README.md`, `docs/how-it-works.md`, and `docs/limitations.md` when
   behavior, diagrams, or public API change. Keep `how-it-works.md` simple
   enough for a new reader, with Mermaid diagrams for the problem, the
   solution flow, and the implementation flow.
9. Add or extend tests for every new behavior, including failure and
   `UNVERIFIED` paths.
10. Do not start a later step until the current step's acceptance criteria pass.

# Implementation order

## Step 0 — Keep docs and code quality true
Before and after every later step:
- `docs/how-it-works.md` still explains the problem, the solution, and the
  implementation with diagrams
- report escaping tests still pass
- sample apps still show planted bugs vs owner-checked routes
- `docs/code-check.md` still matches the library

## Step 1 — Make real CRUD apps seedable and coverage-honest
Implement these public-API additions in `ownercheck-spring`, with matching core
support where needed:

1. Richer Tier 2 payload synthesis:
   - bean-validation constraints such as `@NotNull` and `@Size`
   - constructors, getters, and Jackson naming
   - required discriminator fields currently blanked by name heuristics
2. Flexible id extraction:
   - configurable id JSON path
   - common alternate keys such as `uuid` and `orderId`
   - nested ids such as `data.item.id`
   - composite keys when the target route needs more than one value
3. Explicit mutation payloads:
   - `.attackBody(method, pathTemplate, supplier)`
   - optional `@OwnerAttack` helper on the test class
   - use the supplied body for PUT/PATCH when auto-synthesis cannot
4. Coverage gate:
   - `.failOnUnverified(boolean)`, default `false` to preserve Phase 1 behavior
   - when `true`, fail after writing reports if `unverifiedCount > 0`
5. Direct seed verification:
   - before attacking a trusted `SeededResource`, GET it as User A
   - if the record is missing or the canary is absent, mark `UNVERIFIED`
6. POST creators that require query parameters.
7. Inject generated parent ids into nested Tier 1 seed payloads.
8. Optional isolation:
   - after-audit cleanup callback
   - document when `@Transactional` rollback is safe

Acceptance criteria for Step 1:
- Existing sample tests still pass with the same vulnerable/secure outcomes.
- New fixture tests cover successful seeding, explicit attack bodies,
  `failOnUnverified`, and honest `UNVERIFIED` reasons.
- `ownercheck-core` still has no Spring imports.
- README and `docs/how-it-works.md` document every new builder method.
- Report escaping remains intact.

## Step 2 — Phase 2 real-repository benchmarks
Choose 3 real open-source Spring Boot repositories with REST APIs and tests.
For each repository:
- add the smallest possible ownercheck audit test
- record endpoints discovered, verified, vulnerable, safe, public, unverified
- record false positives and missed planted or known issues
- do not hide unverified endpoints

Write the results to `docs/benchmarks.md` with exact repo names, commits, setup
notes, and limitations.

Acceptance criteria for Step 2:
- Three repositories are benchmarked.
- Numbers are measured from actual runs.
- Failures and unverified causes are listed, not summarized away.

## Step 3 — `ownercheck-testgen`
Add a new Maven module `ownercheck-testgen`.

Behavior:
- Read `ownercheck-report.json`.
- For each `VULNERABLE` finding, generate a standalone JUnit 5 test class named
  like `OrderGetAuthorizationRegressionTest.java`.
- The generated test must reproduce the User A vs User B request and assert the
  leak proof.
- Generated tests must compile against the target app's existing test setup.
- Generated source must be readable Java, with escaped string literals.
- Do not generate tests for `SAFE`, `PUBLIC_ALLOWED`, or `UNVERIFIED`.

Acceptance criteria for Step 3:
- vulnerable-shop findings generate compiling regression tests.
- A generated test fails while the planted bug exists and can pass after the
  ownership check is added.
- README documents how to run generation.

## Step 4 — GitHub Action and CI output
Add:
- SARIF output beside the existing JSON and HTML reports
- a `github-action` that reads the report, posts a concise PR comment, and
  fails when new `VULNERABLE` findings exist
- coverage counts in the CI summary: verified, unverified, public, vulnerable
- escaped output in comments and SARIF messages

Acceptance criteria for Step 4:
- A sample workflow consumes a real report from this repository.
- The PR comment includes vulnerable count, unverified count, and the top
  findings with evidence.
- JSON schema remains backward compatible or is versioned.

## Step 5 — Broader coverage and developer experience
Only after Steps 1–4:
- POST attacks that accept a foreign resource id
- IDs in JSON bodies and unregistered query parameters
- collection/list leaks such as `GET /api/orders`
- unauthenticated probes
- report merging or unique default report paths per audit class
- Spring Security helpers for `jwt()` and `user()`
- Gradle usage docs
- `@PublicEndpoint` usable without a compile-scope library dependency
- discovery unit tests
- planted PATCH and nested mutation cases in the samples

Vertical user-vs-admin checks and WebFlux support belong after this step, in v2.

# Out of scope unless a later prompt says otherwise
- Rewriting Phase 1 from scratch
- Weakening verification to reduce `UNVERIFIED` counts
- Marking a route `SAFE` because it returned 2xx with no proof
- Adding Spring dependencies to `ownercheck-core`
- Claiming benchmark results that were not run
- Copying sample demo tokens into production authentication advice

# Done definition
A step is done only when:
- code, tests, and docs are updated
- `mvn clean test` passes
- sample acceptance criteria still hold:
  - vulnerable-shop catches the planted IDORs with canary evidence
  - secure-shop reports zero `VULNERABLE` findings
- new behavior is described in `README.md` and `docs/how-it-works.md`
- remaining limits are described in `docs/limitations.md`
- security-sensitive changes are reflected in `docs/code-check.md`
```
