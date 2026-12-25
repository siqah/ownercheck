# ownercheck Phase 1 limitations

`ownercheck` is designed to fail safe: when it cannot create a trustworthy test it reports
`UNVERIFIED` instead of guessing. This document lists what Phase 1 does **not** do, so the
boundaries of a clean report are clear. Items marked *planned* belong to later phases and
are not implemented in this repository.

## 1. What is tested

- **Horizontal BOLA/IDOR only.** The audit checks whether User B can read or modify a
  resource owned by User A. Vertical privilege escalation (a lower-privileged user reaching
  an admin function), unauthenticated access, and missing-authentication checks are not
  covered.
- **No unauthenticated probing.** Both attacks and observations use the configured `userA`
  and `userB` identities. Public endpoints are reported from configuration/annotations
  only; ownercheck never verifies that they really are public or really are safe.
- **HTTP targets are limited.** Only `GET`, `PUT`, `PATCH`, and `DELETE` endpoints are
  attacked. `POST` is used only to create seed data and is never reported as a target.
  `HEAD`, `OPTIONS`, `TRACE`, and other methods are ignored.
- **Endpoints need a resource identifier.** A route is in scope only if it has a path
  variable or has a `@RequestParam` whose name was declared with `.ownerParam(...)`.
  Collection/list endpoints such as `GET /api/orders` (no identifier, owner derived from
  the authenticated principal) and nested filters (for example
  `GET /api/orders/{id}/items` with no item id) are out of scope.
- **Path wildcards are skipped.** Spring mappings containing `*` or `?` are not treated as
  concrete resources.
- **Only Spring MVC annotation controllers are discovered.** `@RestController` and
  `@Controller` beans registered in `RequestMappingHandlerMapping` are scanned. WebFlux,
  functional router DSLs (`RouterFunction`), servlet filters, and non-Spring frameworks are
  not supported. `ownercheck-core` itself has no framework dependency, but the Spring
  integration targets Spring MVC only.
- **Spring Boot 3.x / Jakarta only.** The reactor is built against Spring Boot `3.5.16` and
  Java 17. Spring Boot 2.x is not supported.
- **One report per audit run.** Every audit run writes both report files to its report
  directory. Running several audit classes with the same `.reportTo(...)` directory
  overwrites the previous report; there is no merging yet.

## 2. Test isolation and side effects

- **No automatic transaction rollback.** ownercheck does not wrap the audit in
  `@Transactional` and does not restore application state. Attack requests really execute
  against the test application; `PUT`, `PATCH`, and `DELETE` really change it.
- **Fresh seed per target endpoint.** The isolation mechanism is that each target endpoint
  gets its own User A record before it is attacked, so the `DELETE` test cannot destroy the
  record used by the `GET` test. This does not undo the mutations themselves.
- **Persistent state accumulates.** Created and mutated records remain in the test
  application's database or in-memory store for the rest of the test class (and JVM), which
  may break unrelated tests that assert exact counts or assume a clean dataset. Use an
  isolated test database/container and unique data where possible.
- **Sibling `GET` is required to observe mutations.** A `PUT`/`PATCH`/`DELETE` target is
  verified through a `GET` endpoint with the same path template. If no such endpoint
  exists, or User A's baseline `GET` does not return 2xx, a 2xx mutation is reported
  `UNVERIFIED` (unless the mutation response itself leaks an owner canary).
- **MockMvc fidelity.** Requests run in-process through `MockMvc`; there is no real network,
  servlet container, or reverse proxy. Security filters, CORS, rate limiting, or gateway
  rules behave only as configured in the test context. This cannot find issues that only
  appear in deployment.
- **Identity providers are your responsibility.** The `userA`/`userB` callbacks must attach
  whatever headers or cookies the application expects. If User A's credentials are invalid,
  seeding or the baseline `GET` fails and the endpoint becomes `UNVERIFIED`; if User B's
  credentials are invalid, blocked responses may look `SAFE`. Use dedicated, valid test
  identities.

## 3. Seeding limitations

### General

- **Seed ids and canaries must flow through the API.** ownercheck only creates data through
  HTTP requests. It does not insert rows directly into a database.
- **Canaries must survive the round trip.** Leak detection searches User B's response body
  for the exact owner canary string, and mutation verification searches User A's follow-up
  body for the exact attacker canary string. If validation trims, normalizes, truncates,
  hashes, encrypts, or omits the marked field, proof fails: a real leak can be misreported as
  `SAFE`, or a mutation as `UNVERIFIED`/`SAFE`. Similarly, a response that serializes the
  canary with escaping that changes the raw string can evade the substring check.
- **Only textual canary carriers are recognized.** Canaries are marker strings, not numbers
  or booleans. For explicit payloads, a string is treated as a canary if it contains
  `CANARY` (case-insensitive) or starts with `OC-`; otherwise pass an explicit canary set to
  `.seed(..., Set<String>)`.
- **Multiple canaries are supported.** An explicit recipe may carry several canary strings;
  a response body containing any of them counts as a leak, and the report names one matching
  canary.

### Tier 1: explicit seeds

- **`.seed(...)` and `@OwnerSeed` payload recipes target a `POST` creator.** They are keyed
  by HTTP method and path template (normalized for leading/trailing slashes). Annotated
  helpers with a non-`POST` target are rejected. Recipes are sent as JSON, with the
  creator's declared consumes type if it is unambiguous.
- **Configuration registered earlier wins over annotations.** The extension calls
  `builder.seedFrom(testInstance)` after `configureOwnerCheck()`, and annotation scanning
  uses put-if-absent semantics. A `.seed(...)` recipe registered in
  `configureOwnerCheck()` for the same `POST` endpoint is therefore kept instead of an
  `@OwnerSeed` payload method, and when several sources register the same recipe or direct
  seed, the first one wins.
- **Payload recipe failure is not fatal to seeding.** If a Tier 1 recipe throws, returns
  `null`, contains no recognizable canary, cannot be serialized, or the creating `POST`
  fails, ownercheck falls through to Tier 2. If Tier 2 also fails, the `UNVERIFIED` reason
  includes both failures.
- **Direct `SeededResource` values are taken on trust.** `@OwnerSeed` methods returning a
  `SeededResource` must provide at least one canary value and every binding the target route
  needs (path variables and query parameters; use the five-argument constructor with
  `parameterValues` for non-trivial routes). ownercheck does not verify that the record
  really exists or really belongs to User A before attacking. If the preset record is
  missing, a `GET` typically returns an error, which may be classified `SAFE`.
- **Direct seeds match the target endpoint exactly.** They are matched by HTTP method and
  path template, not by pattern or wildcard. A direct seed for `GET /api/orders/{id}` does
  not seed `GET /api/orders/{orderId}/items/{itemId}` or `DELETE /api/orders/{id}`.
- **Creator selection.** For a target, the creator is the discovered `POST` endpoint whose
  path template exactly equals the target's collection path (target path with the final
  variable removed). If several exist, ones with an `@RequestBody` are preferred. A single
  endpoint serving multiple HTTP methods via an unrestricted `@RequestMapping` is expanded
  into separate `POST`/`GET`/etc. endpoints, so it can act as a creator only if that matches
  the target's shape.

### Tier 2: automatic creation

- **Simple DTOs and records only.** The payload factory builds a JSON object from instance
  fields (including inherited fields, skipping `static`, `transient`, synthetic, and
  `@JsonIgnore` fields), honoring `@JsonProperty` on fields. It does not invoke constructors,
  builders, or factory methods, and does not understand bean-validation constraints,
  `@JsonCreator`, `@JsonUnwrapped`, custom serializers/deserializers, getter-only properties,
  or Jackson naming strategies other than field-level `@JsonProperty`.
- **Limited value heuristics.** One generated canary is injected into the first usable
  string field, plus string fields whose names contain `email`/`mail` (value
  `canary@example.test`) or `url`/`uri`/`link`/`website` (value
  `https://example.test/canary`). Strings named like currency/country/locale/language/phone
  get safe fixed defaults. Other strings get the canary. Collections and arrays are empty;
  maps, `JsonNode`, and `Optional` are `null`; enums use their first constant; UUID and
  date/time scalars get current values.
- **Server-controlled fields are blanked by name.** Fields named `id`, `*Id`, `*ID`,
  `*_id`, or named `ownerId`, `userId`, `accountId`, `customerId`, `tenantId`, `createdBy`,
  `updatedBy`, `status`, `state`, `role`, `type`, `kind`, `createdAt`, `updatedAt`,
  `deleted`, `version` are ignored as canary carriers. Strings and objects in those fields
  become `null`; numeric primitives become `1`; booleans become `false`. A field whose name
  happens to match but which the application actually requires (for example a required
  `type` discriminator) makes creation fail with a clear `UNVERIFIED` reason; use Tier 1
  for those.
- **Nested objects are shallow and depth-limited.** Nested DTOs/records are built
  recursively up to depth 3. Interfaces, abstract classes, `java.*` types, and maps inside
  DTOs are left `null`. If the only canary carrier is beyond those bounds, generation fails
  and the endpoint is `UNVERIFIED`.
- **Top-level body shapes.** A top-level `String` body is sent as the canary string; a
  top-level `Map`, `Object`, or `JsonNode` body becomes `{"name": "<canary>"}`. Top-level
  interfaces, abstract classes, collections, arrays, `java.*` types, and scalar roots are
  rejected as unsupported.
- **Id extraction is narrow.** After a 2xx creating `POST`, the id is read from JSON root
  `id`, then `data.id`, then the last path segment of the `Location` header. Nested shapes
  such as `data.item.id`, non-`id` key names, embedded URLs, composite keys, and id values
  found only in the request contract are not supported. Prefer Tier 1 in those cases.
- **Synchronous creation is assumed.** The `POST` must return 2xx with an extractable id
  immediately. Asynchronous `202` creation that produces the id later will not be observed.
- **Mutations also need a synthesizable body.** If a `PUT`/`PATCH` target declares an
  `@RequestBody` type the factory cannot synthesize (or with no usable string field for the
  attacker canary), the mutation is reported `UNVERIFIED`; there is currently no API to
  supply an explicit attack payload. A `GET` target with an `@RequestBody` is likewise
  `UNVERIFIED`.

### Query-scoped endpoints

- **Opt-in scope.** An endpoint with no path variables enters scope only when it declares a
  `@RequestParam` whose name is passed to `.ownerParam(...)`. Query parameters must be
  declared with `@RequestParam` (not just read manually from `HttpServletRequest` or bound
  as a model attribute).
- **Binding rules.** Every query parameter discovered on the target must be bound, otherwise
  the planner cannot build a request and the endpoint is reported `UNVERIFIED` with an
  explanation. After Tier 1/2 creation, the newly created id is bound only when the target
  has exactly one query parameter. Routes with several query parameters need a direct
  `SeededResource` that supplies all bindings; otherwise seeding fails `UNVERIFIED`.
- **No query params on creating endpoints.** Only a `@RequestBody`-based Tier 2 payload is
  synthesized. If the creating `POST` itself requires query parameters, Tier 2 cannot
  create a seed.
- **Seed payload filters are not derived from query parameters.** Tier 1 payloads must be
  self-contained; ownercheck does not inject the created id or query values into your
  recipe.

### Nested routes

- **Parent seeding is recursive, but only through audited parent endpoints.** For a target
  such as `/api/orders/{orderId}/items/{itemId}`, ownercheck looks for an audited attack
  target whose path shape matches the parent prefix up to each placeholder
  (`/api/orders/{}`), preferring `GET`, and seeds it first. Parent variable names do not
  have to match; values are bound positionally.
- **Literal parent segments must match exactly.** If the parent prefix is not itself an
  audited endpoint with path variables (for example, only a `POST /api/orders` exists and
  `GET /api/orders/{id}` is missing, excluded from discovery by not being a controller
  mapping, or uses a different literal path), parent seeding fails and the nested endpoint
  is `UNVERIFIED`.
- **All literal placeholders in the creating path must correspond to parent resources.**
  The creating path may have exactly one fewer path variable than the target (the final id
  comes from creation). If the creating path contains extra or fewer parent placeholders
  than expected, seeding fails with a clear reason.
- **One seed per nested target.** The parent is created fresh for the nested target and
  reused to create the child. Tier 1 recipes that need the generated parent id in the body
  are not supported (the parent id is only substituted into the creating path template).
- **Deeper nesting works only as far as audited endpoints exist at every level.** Each
  intermediate prefix must itself be seedable.

### Tier 3: unseeded endpoints

- An endpoint with no matching creator, no usable recipe, and no direct seed is reported
  `UNVERIFIED` with the concrete failure chain. This is deliberate: no request is sent when
  there is no User A data to target. An unseeded endpoint can therefore hide a
  vulnerability, and its `UNVERIFIED` status is the signal to add a seed.

## 4. Verification blind spots

- **GET without a canary in the body is `SAFE`.** If an endpoint returns another user's data
  but omits the canary-bearing field, returns a transformed view of it, or returns data for
  a different record that happens to skip the canary, ownercheck cannot distinguish that
  from a correctly authorized empty response. A `200 []` is intentionally not treated as a
  leak.
- **GET response must be 2xx.** Redirects (`3xx`) are not followed by `MockMvc` by default
  and are classified `UNVERIFIED`. If the application only reveals a leak after following a
  redirect, it is not detected.
- **Only 401/403/404 count as a clear block.** Other denial statuses (`400`, `405`, `409`,
  `422`, `429`, `5xx`, etc.) produce `UNVERIFIED`, not `SAFE`. Owner checks that reject
  requests with `400` or `422` will therefore require follow-up rather than producing a
  clean report; consider aligning the application's denial status or relying on the
  mutation observation to prove safety.
- **Mutations require post-attack observation or a response leak.** A 2xx `PUT`/`PATCH` with
  no canary in the response and no usable follow-up `GET` is `UNVERIFIED` even if the
  endpoint is vulnerable. A 2xx `DELETE` whose follow-up `GET` still returns 2xx is treated
  as unchanged (`SAFE`) for the purpose of User A's data, even if other side effects
  occurred.
- **Mutation verification depends on the attacker canary being persisted.** Payload-carrying
  `PUT`/`PATCH` attacks inject a fresh attacker canary into a synthesized body field. If the
  application ignores that field, strips it, or stores it somewhere the follow-up `GET`
  does not serialize, the follow-up is reported unchanged (`SAFE`) without comparing other
  fields against the baseline. A change that affects only other fields can be missed. When
  there is no attacker canary (bodyless mutations), a follow-up body that merely differs
  from the baseline is reported `UNVERIFIED`, because the difference cannot be attributed
  to the attack; only a `404`/`410` follow-up counts as proof.
- **Dynamic responses can hide or mimic changes.** With attacker-canary payloads, response
  fields such as timestamps or computed values do not affect verification. For bodyless
  mutations, any baseline/follow-up difference (for example a last-access timestamp) leads to
  `UNVERIFIED`, not `VULNERABLE`.
- **Follow-up `410` on bodyless mutations is treated as removed**; `404`/`410` after a
  payload-carrying mutation is also treated as changed. Other unexpected follow-up statuses
  are `UNVERIFIED`.
- **A bare 2xx on POST is never attacked or verified.** `POST` collection endpoints are
  creators only. Mass assignment, over-posting, privilege escalation through request-body
  ids, and business-logic flaws are out of scope.
- **No IDOR through body or non-owner query parameters.** Only path variables and
  explicitly registered `@RequestParam` values are bound as resource identifiers. An
  endpoint that trusts an id in the request body or in an unregistered query parameter is
  not tested.
- **Public allowlists suppress testing.** `@PublicEndpoint` and `.allowPublic(...)` produce
  `PUBLIC_ALLOWED` without sending any request. A mistaken allowlist entry hides a real
  vulnerability. Review every `PUBLIC_ALLOWED` finding; the evidence text records whether it
  came from the annotation or the explicit allowlist rule.
- **Seed failures and planner gaps are `UNVERIFIED`, not skipped.** Endpoints whose seed
  was created but could not be fully bound are still listed as `UNVERIFIED` so that
  coverage holes are visible in `unverifiedCount` and the report's coverage warning.
- **Report evidence is intentionally stable except for random canaries.** Owner and
  attacker canaries are random per run (`OC-CANARY-<hex>`, `OC-ATTACK-<hex>`). Do not
  snapshot full evidence strings or request summaries that include ids created at runtime.

## 5. Configuration, discovery, and execution

- **MockMvc must expose an application context for automatic handler-mapping lookup.**
  `OwnerCheck.with(mockMvc)` derives `RequestMappingHandlerMapping` from the dispatcher
  servlet's `WebApplicationContext`; if the MockMvc instance was built without one, use
  `OwnerCheck.with(mockMvc, handlerMapping)`. When several mappings exist, the bean named
  `requestMappingHandlerMapping` is preferred; otherwise pass the mapping explicitly.
- **One audit per test class.** `OwnerCheckExtension` caches the `AuditReport` per test
  class for the lifetime of the test class context. Configuration is read once in the first
  `beforeEach`; changing builder state later has no effect. It also resolves only
  `AuditReport` parameters, not other parameter types.
- **Test instance state.** The extension calls `builder.seedFrom(testInstance)` on the
  first test instance, so `@OwnerSeed` methods run against that instance. Annotated helper
  methods must be no-argument instance methods and their supplier exceptions are wrapped in
  `SeedSupplierException`.
- **Include/exclude patterns match path templates.** Patterns are Ant-style and are matched
  against templates such as `/api/orders/{id}`, not against concrete requested URLs.
  `excludePaths` wins over `includePaths`. Parent resources used for nested seeding are not
  required to be inside `includePaths`, but they must still be discovered attack targets in
  the handler mapping.
- **Parallel execution is not coordinated.** Two audit classes running concurrently against
  the same application state and report directory can interfere with each other's data and
  overwrite reports. Run ownercheck audits sequentially or give each class an isolated
  context and report directory.
- **Failure gate timing.** `failOnVulnerabilities` defaults to `true` and throws
  `OwnerCheckFailureException` after both reports are written. It depends only on
  `VULNERABLE` findings, not on `unverifiedCount`; a project that wants coverage enforcement
  must assert `report.unverifiedCount()` itself.
- **No machine-readable CI schema yet.** Reports are JSON and HTML written to a local
  directory. SARIF output, upload, annotations, and PR gating are *planned* for Phase 4 and
  are not present now.

## 6. Pending phases

Phase 1 has been exercised only against the two bundled sample applications and the
in-module fixture tests. Therefore:

- There is **no real-repository benchmark data** yet — *planned* for Phase 2. False
  positive and false negative rates on applications with complex persistence, validation,
  DTO mapping, and security configurations are unmeasured.
- There is **no test-generation module** (`ownercheck-testgen`) yet — *planned* for
  Phase 3.
- There is **no GitHub Action or CI integration** yet — *planned* for Phase 4.

Until those phases exist, treat `UNVERIFIED` counts as a required manual follow-up and
review every `PUBLIC_ALLOWED` and `SAFE` finding against the blind spots above.
