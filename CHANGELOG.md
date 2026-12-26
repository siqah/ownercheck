# Changelog

All notable changes to ownercheck are documented in this file.

## 0.2.0-SNAPSHOT

- Optional boxed server-controlled fields such as `Integer id` are left null, so
  auto-seed does not overwrite an existing row by sending `"id": 1`.
- Created seeds are re-read as User A before each attack when a GET is available.
- Discovery reads `@RequestBody` / `@RequestParam` from implemented interfaces,
  including OpenAPI-generated APIs.
- MockMvc requests are mutated through `AbstractMockHttpServletRequestBuilder` so
  one jar works on Spring Framework 6 and 7.
- Telephone fields with a short `@Size(max)` use a digit string that fits.
- Verification matches owner canaries after JSON unescape and URL decoding.
- Structured GET proof: User B is `VULNERABLE` when the 2xx body matches User A's
  private representation, even if the canary field was omitted.
- Configurable denial statuses, optional redirect following, and optional
  `PUBLIC_ALLOWED` probing.
- Mutations can be observed through a collection `GET` when no sibling `GET` exists.
- Baseline field diffs catch unauthorized changes when the attacker canary is ignored.
- POST routes with a foreign resource id, collection lists, body/query ids, and
  unauthenticated probes.
- SARIF reports, report merging, unique default report directories, Spring Security
  identity helpers, `ownercheck-annotations`, `ownercheck-testgen`, and a GitHub Action.
- `@PublicEndpoint` can be used from `ownercheck-annotations` without a compile-scope
  dependency on `ownercheck-spring`.
- `@PublicEndpoint` now lives in the annotation-only `ownercheck-annotations` jar, and
  reactor module versions match `0.2.0-SNAPSHOT`.
- `ownercheck-testgen` builds a runnable CLI jar with a main class, and SARIF output
  points `informationUri` at the project repository.

## 0.1.0-SNAPSHOT

- Phase 1 library: discovery, seeding, User B attacks, canary/state-change verification,
  JSON/HTML reports, and the vulnerable/secure sample shops.
