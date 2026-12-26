# ownercheck limitations

`ownercheck` is designed to fail safe: when it cannot create a trustworthy test it reports
`UNVERIFIED` instead of guessing. This document lists what ownercheck does **not** do, so
the boundaries of a clean report are clear.

## 1. What is tested

- **Horizontal BOLA/IDOR only.** The audit checks whether User B can read or modify a
  resource owned by User A. Vertical privilege escalation (a lower-privileged user reaching
  an admin function) is v2 and is not covered.
- **Unauthenticated probing is opt-in.** Default attacks use `userA` and `userB`.
  `.probeUnauthenticated(true)` repeats each attack with no credentials and reports a
  canary leak as `VULNERABLE`.
- **HTTP targets.** `GET`, `PUT`, `PATCH`, and `DELETE` are attacked. `POST` is attacked
  only when the route has a path variable and a sibling `GET` exists. Collection `POST`
  creators are used to seed data. `HEAD`, `OPTIONS`, `TRACE`, and other methods are
  ignored.
- **Collection lists are in scope by default.** `GET /api/orders` is attacked unless
  `.includeCollectionLists(false)` is set. Nested filters with no item id still need a
  path variable or an owner-like query parameter.
- **Path wildcards are skipped.** Spring mappings containing `*` or `?` are not treated as
  concrete resources.
- **Only Spring MVC annotation controllers are discovered.** `@RestController` and
  `@Controller` beans registered in `RequestMappingHandlerMapping` are scanned. WebFlux,
  functional router DSLs (`RouterFunction`), servlet filters, and non-Spring frameworks are
  not supported. `ownercheck-core` itself has no framework dependency, but the Spring
  integration targets Spring MVC only.
- **Spring Boot 3+ / Jakarta.** The reactor is built against Spring Boot `3.5.16` and
  Java 17. Phase 2 also ran on Spring Boot 4.2. Spring Boot 2.x / `javax` is not
  supported.
- **Reports.** Direct `.run()` writes JSON, HTML, and SARIF to `target/ownercheck` by
  default. `@OwnerCheckTest` uses `target/ownercheck/<TestClass>` unless `.reportTo(...)`
  was set. `.mergeReports(true)` merges into an existing JSON report in the same
  directory.

## 2. Test isolation and side effects

- **No automatic transaction rollback.** ownercheck does not wrap the audit in
  `@Transactional` and does not restore application state. Attack requests really execute
  against the test application; `PUT`, `PATCH`, and `DELETE` really change it.
- **Fresh seed per target endpoint.** The isolation mechanism is that each target endpoint
  gets its own User A record before it is attacked, so the `DELETE` test cannot destroy the
  record used by the `GET` test. This does not undo the mutations themselves.
- **Cleanup is opt-in via `.afterAudit(...)`.** Callbacks run once per `run()` in
  registration order after the JSON, HTML, and SARIF reports are written and before failure gates throw, and
  receive the completed report. If an unexpected failure occurs before a report can be
  built, callbacks receive `null` so they can still attempt cleanup. If cleanup throws while
  an audit or gate failure is already propagating, the cleanup exception is attached as
  suppressed to preserve the original failure; if cleanup alone fails, `run()` throws an
  `IllegalStateException` wrapping it. Cleanup itself is developer code and ownercheck does
  not verify that it actually removed anything.
- **`@Transactional` rollback is only safe in limited cases.** Annotating the test with
  `@Transactional` rolls back writes when every synchronous MockMvc write joins the same
  test transaction (for example, JPA repositories using the transaction-bound
  `EntityManager`). It does **not** roll back writes committed independently through
  `Propagation.REQUIRES_NEW`, `TransactionTemplate`, `@Async`/other threads, manual JDBC
  connections, or non-transactional stores such as files, caches, in-memory maps, or remote
  services. It can also hide flush/commit-time errors and differs from production
  transaction boundaries; prefer `.afterAudit(...)` cleanup or an isolated test
  database/container when transaction rollback would mask behavior.
- **Persistent state accumulates.** Created and mutated records remain in the test
  application's database or in-memory store for the rest of the test class (and JVM) unless
  you register cleanup or safely use transaction rollback. This may break unrelated tests
  that assert exact counts or assume a clean dataset. Use an isolated test
  database/container and unique data where possible.
- **Mutations are observed through a sibling `GET` or the collection `GET`.** If neither
  exists, or User A's baseline read does not return 2xx, a 2xx mutation is reported
  `UNVERIFIED` unless the mutation response itself leaks an owner canary.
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
  for the owner canary after JSON unescape and URL decoding. If validation trims,
  normalizes, truncates, hashes, encrypts, or omits the marked field, proof fails: a real
  leak can be misreported as `SAFE`, or a mutation as `UNVERIFIED`/`SAFE`. Structured GET
  proof can still mark `VULNERABLE` when User B's body matches User A's private
  representation and User A's baseline contained the canary.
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
- **Creator query parameters need explicit values when they cannot be derived.**
  `.seedQuery("POST", path, Map)` and `@OwnerSeed(query = {"name=value"})` register query
  values for a creating endpoint (annotation entries split on the first `=`). Explicit
  `.seedQuery(...)` values win over annotation entries. Tier 1 never invents a value for a
  required query parameter: if it is not configured and does not match a creator
  path-variable or parent binding, the `POST` is not sent and the endpoint is `UNVERIFIED`
  with the missing parameter names. Only named `@RequestParam` declarations are discovered;
  parameters read manually from `HttpServletRequest`, model attributes, or unannotated
  parameter maps are not. Configuration keys are not matched against arbitrary extra query
  parameters, though explicit entries not declared on the discovered creator are still
  sent on Tier 1 creation when the creator cannot be discovered.
- **Tier 2 query defaults and optional parameters.** For a required creator query parameter
  with no configured or bound value, Tier 2 sends a fixed default based on the declared Java
  type (`String` → `ownercheck`, numbers → `1`/`1.0`, booleans → `true`, char → `a`, enum →
  first constant, UUID/date-time → current value). It does not read bean-validation
  constraints on query parameters and does not know allowed domain values; if the server
  rejects the default, creation fails and the endpoint is `UNVERIFIED`. Optional query
  parameters (`required = false`, a `defaultValue`, or `Optional<T>`) are omitted unless
  configured or matched by a binding, so any server default applies. Unsupported required
  parameter types fail synthesis with an exact reason.
- **Configuration registered earlier wins over annotations.** The extension calls
  `builder.seedFrom(testInstance)` after `configureOwnerCheck()`, and annotation scanning
  uses put-if-absent semantics. A `.seed(...)` recipe or `.seedQuery(...)` registered in
  `configureOwnerCheck()` for the same `POST` endpoint is therefore kept instead of an
  `@OwnerSeed` payload method or query entry, and when several sources register the same
  recipe, query map, or direct seed, the first one wins.
- **Payload recipe failure is not fatal to seeding.** If a Tier 1 recipe throws, returns
  `null`, contains no recognizable canary, cannot be serialized, or the creating `POST`
  fails, ownercheck falls through to Tier 2. If Tier 2 also fails, the `UNVERIFIED` reason
  includes both failures.
- **Direct `SeededResource` values are verified as User A before use.** `@OwnerSeed` methods
  returning a `SeededResource` must provide at least one canary value and every binding the
  target route needs (path variables and query parameters; use the five-argument constructor
  with `parameterValues` for non-trivial routes). Before attacking, ownercheck sends a `GET`
  as User A to the target's own `GET` endpoint, or for a mutation target to the sibling `GET`
  at the same path template. The response must be `2xx` and contain at least one seed canary.
  Otherwise the endpoint is `UNVERIFIED` and no attack is sent; exact reasons include:
  - no sibling `GET` exists for a mutation target,
  - the verifying `GET` is missing a seed binding,
  - User A's identity provider fails,
  - the `GET` cannot be executed or returns a non-2xx status,
  - the body is empty or contains none of the seed canaries.
  The sibling `GET` must be discoverable in the handler mapping, though it does not need to
  be inside `includePaths`. This adds one extra `GET` per direct seed and assumes the target
  or sibling `GET` serializes a canary-bearing field for User A.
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

- **Simple DTOs, records, and supported accessors only.** The payload factory builds a JSON
  object from instance fields (including inherited fields, skipping `static`, `transient`,
  synthetic, and `@JsonIgnore` fields), matched public getters, and writable or explicitly
  `@JsonProperty`-annotated getter-only properties. It honors `@JsonProperty` on fields,
  getters, and constructor parameters, and class-level `@JsonNaming` with the standard
  Jackson strategies (`SNAKE_CASE`, `UPPER_SNAKE_CASE`, `KEBAB_CASE`, `LOWER_DOT_CASE`,
  `LOWER_CASE`, `UPPER_CAMEL_CASE`, `LOWER_CAMEL_CASE`). Unknown custom naming strategies
  fail synthesis rather than guessing.
- **Constructors are a fallback or explicit `@JsonCreator`.** Constructors are used when a
  class has no usable fields, or when a constructor is annotated with `@JsonCreator`.
  Parameter names come from `@JsonProperty`, `@ConstructorProperties`, or Java parameter
  names (`-parameters`); if none are available, synthesis fails with an `UNVERIFIED` reason.
  It does not invoke constructors, builders, static factory methods, or single-argument
  delegating creators, and does not understand `@JsonUnwrapped`, custom
  serializers/deserializers, or setter-only properties without fields/getters. If automatic
  synthesis cannot build a creator body, use Tier 1 `.seed(...)` / `@OwnerSeed`.
- **Supported validation constraints are intentionally limited.** The factory reads
  `jakarta.validation.constraints` and `javax.validation.constraints` annotations by name
  (so no validation library is required at runtime) for `@NotNull`, `@NotBlank`,
  `@NotEmpty`, `@Size`, `@Min`, `@Max`, `@Positive`, `@PositiveOrZero`, `@Negative`,
  `@NegativeOrZero`, and `@Email` on fields, getters, and constructor parameters. Other
  constraints (`@Pattern`, `@Digits`, `@DecimalMin`/`@DecimalMax`, custom validators,
  Hibernate-specific annotations) and validation groups are ignored. Phase 2
  petclinic-rest creates failed HTTP 400 on `@Pattern` name rules for that reason.
  Unsatisfiable bounds
  (for example `@Size(min = 5, max = 2)`) fail with a clear `UNVERIFIED` reason.
  Shortened canaries must keep at least 8 characters; if `@Size(max = ...)` leaves less room
  than that, synthesis fails instead of using a weak leak marker. Required collections and
  arrays are filled up to 100 items; a required non-empty `Map` or required `Optional` is
  not synthesized and fails with a clear reason.
- **Limited value heuristics.** One generated canary is injected into the first usable
  string field, plus string fields whose names contain `email`/`mail` (value
  `canary@example.test`) or `url`/`uri`/`link`/`website` (value
  `https://example.test/canary`). Strings named like currency/country/locale/language/phone
  get safe fixed defaults, including a 10-digit phone when `@Size(max)` is shorter than
  `+15555550100`. Optional boxed ids such as `Integer id` are left null. Other strings get
  the canary. Collections and arrays are empty
  unless a minimum size is required through `@NotEmpty`/`@Size(min = ...)`; maps,
  `JsonNode`, and `Optional` are `null` unless required (`@NotNull Map` becomes `{}`,
  `@NotNull JsonNode` becomes `{"name": "<canary>"}`); enums use their first constant; UUID
  and date/time scalars get current values.
- **Server-controlled fields are blanked by name unless required.** Fields named `id`,
  `*Id`, `*ID`, `*_id`, or named `ownerId`, `userId`, `accountId`, `customerId`, `tenantId`,
  `createdBy`, `updatedBy`, `status`, `state`, `role`, `type`, `kind`, `createdAt`,
  `updatedAt`, `deleted`, `version` are ignored as canary carriers when nullable. Strings
  and objects in those fields become `null`; numeric primitives become `1`; booleans
  become `false`. If validation or `@JsonProperty(required = true)` marks the field
  required, a valid non-null value is synthesized instead (required strings get the canary,
  enums their first constant, booleans/numbers a valid default). There is no semantic check
  of allowed discriminator values: if the application only accepts specific strings such
  as `"CARD"` or `"BANK"`, creation may still fail with a 4xx response and the endpoint is
  `UNVERIFIED`; use Tier 1 for those.
- **Nested objects are shallow and depth-limited.** Nested DTOs/records are built
  recursively up to depth 3. Interfaces, abstract classes, and `java.*` types are left
  `null` (and become `UNVERIFIED` if required by validation); maps inside DTOs are `null`
  unless `@NotNull`. If the only canary carrier is beyond those bounds, generation fails
  and the endpoint is `UNVERIFIED`.
- **Top-level body shapes.** A top-level `String` body is sent as the canary string; a
  top-level `Map`, `Object`, or `JsonNode` body becomes `{"name": "<canary>"}`. Top-level
  interfaces, abstract classes, collections, arrays, `java.*` types, and scalar roots are
  rejected as unsupported.
- **Id extraction uses simple JSON paths.** By default, after a 2xx creating `POST`, the id
  is read from JSON root `id`, `uuid`, `orderId`, the target's last path-variable name (or
  its only query-parameter name), then `data.id`, then the last path segment of the
  `Location` header. `.idPath(jsonPath)` sets a global path, `.idPath(pathTemplate, jsonPath)`
  overrides it for one target path template, and `.idBindings(pathTemplate, Map)` maps target
  parameter names to JSON paths from the same response for composite cases. Limits:
  - Paths support dotted fields and non-negative array indexes (`data.items[0].id`), not
    full JSONPath (no wildcards, filters, or expressions), and values must be non-blank
    scalars.
  - Config keys match target path templates exactly after normalization. Nested ids such
    as `data.item.id` work through `.idPath(...)`, not by automatic deep search.
  - When `.idPath(...)` is configured, only that JSON path is tried; built-in key and
    `Location` fallbacks are disabled, and a miss is `UNVERIFIED` with the exact path.
  - `.idBindings(...)` keys must be path variables or query parameters of the target, and
    every mapped path must resolve; any missing mapping or target parameter is
    `UNVERIFIED`. It does not change creator-path matching or parent-seeding rules for
    nested routes.
  - Embedded URLs, id values found only in the request contract, and asynchronous `202`
    creation that produces the id later are not observable and remain unsupported.
- **The created id wins over parent bindings.** After Tier 1/2 creation, the created
  resource id is always bound to the target's last path variable (or its only query
  parameter when there are no path variables), even when a parent route also used a
  variable named `id`.
- **Synchronous creation is assumed.** The `POST` must return 2xx with an extractable id
  immediately. Asynchronous `202` creation that produces the id later will not be observed.
- **Mutations without a synthesizable body need an explicit payload.** If a
  `PUT`/`PATCH`/`DELETE` target declares an `@RequestBody` type the factory cannot synthesize
  (or with no usable string field for the attacker canary), the mutation is reported
  `UNVERIFIED` unless an explicit body is registered with `.attackBody(...)` or
  `@OwnerAttack`. Explicit bodies still have limits:
  - Only `PUT`, `PATCH`, and `DELETE` are accepted; `GET` and `POST` bodies are rejected.
  - The supplier is invoked lazily once per attacked target. If it throws or returns `null`,
    the endpoint is `UNVERIFIED` with the failure reason; there is no fallback to automatic
    synthesis.
  - Only strings containing `CANARY` (case-insensitive) or starting with `OC-` are treated
    as attacker canaries. A payload with no marked string can still be proven `VULNERABLE`
    by an owner-canary leak in the mutation response or a `404`/`410` follow-up, but a
    follow-up body that merely differs from the baseline is reported `UNVERIFIED`.
  - The body is serialized as JSON with the endpoint's declared consumes type (default
    `application/json`); multipart, form-urlencoded, XML, and other body formats are not
    supported. A `GET` target with an `@RequestBody` remains `UNVERIFIED`.

### Query-scoped endpoints

- **Opt-in scope.** An endpoint with no path variables enters scope only when it declares a
  `@RequestParam` whose name is passed to `.ownerParam(...)`. Query parameters must be
  declared with `@RequestParam` (not just read manually from `HttpServletRequest` or bound
  as a model attribute).
- **Binding rules.** Every query parameter discovered on the target must be bound, otherwise
  the planner cannot build a request and the endpoint is reported `UNVERIFIED` with an
  explanation. After Tier 1/2 creation, the newly created id is bound only when the target
  has exactly one query parameter. Routes with several query parameters need a direct
  `SeededResource` that supplies all bindings or `.idBindings(...)` mappings for every
  required parameter; otherwise seeding fails `UNVERIFIED`.
- **Creating endpoints still need a `@RequestBody` for Tier 2.** Query parameters are sent
  alongside a synthesized JSON body; a creating `POST` with no `@RequestBody` parameter is
  still rejected by Tier 2. Tier 1 recipes can send configured query parameters, but their
  payload must still carry a detectable canary.
- **Seed payloads do not receive creator query values automatically.** Tier 1 query values
  are sent as request parameters, not injected into the JSON body; only generated
  parent/creator path bindings are available as `{bindingName}` placeholders (see "Nested
  routes"). Creator query values are reused as target query bindings when the names match,
  but a target query parameter with no configured, creator-supplied, or parent binding
  still makes the endpoint `UNVERIFIED`.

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
  reused to create the child. The parent id (and parent parameter bindings) are substituted
  into the creating path template and matching creator query parameters, and are available
  as `{bindingName}` placeholders inside Tier 1 recipe string values (see
  "Tier 1: explicit seeds").
- **Placeholder substitution is limited to Tier 1 payload strings.** Only `{name}` tokens
  inside string values of a Tier 1 recipe payload are replaced, recursively through nested
  objects, arrays, lists, and maps. Non-string scalars, object field names, direct
  `SeededResource` values, Tier 2 synthesized payloads, and `.seedQuery(...)` values are
  not rewritten. A token whose name is not a generated creator/parent binding stays
  literal, substitution is single-pass (an inserted value containing another token is not
  expanded again), and the recursive walk stops at a fixed depth cap of 32. Generated
  bindings include the parent ids and inherited parent parameter bindings; an explicit
  `.seed(..., Set<String>)` canary set is not rewritten and must match the string actually
  sent. Placeholder substitution still requires a recognizable canary in the resulting
  payload.
- **Deeper nesting works only as far as audited endpoints exist at every level.** Each
  intermediate prefix must itself be seedable.

### Tier 3: unseeded endpoints

- An endpoint with no matching creator, no usable recipe, and no direct seed is reported
  `UNVERIFIED` with the concrete failure chain. This is deliberate: no request is sent when
  there is no User A data to target. An unseeded endpoint can therefore hide a
  vulnerability, and its `UNVERIFIED` status is the signal to add a seed.

## 4. Verification blind spots

- **GET without a canary or matching private representation is `SAFE`.** If an endpoint
  returns another user's data but omits the canary-bearing field and the body does not
  match User A's baseline, ownercheck cannot distinguish that from a correctly authorized
  empty response. A `200 []` is intentionally not treated as a leak.
- **Redirects are followed only when enabled.** Default `MockMvc` leaves `3xx` as
  `UNVERIFIED`. `.followRedirects(true)` follows `Location` up to three hops.
- **Default denial statuses are 401/403/404.** Other statuses produce `UNVERIFIED`
  unless `.denyStatuses(...)` includes them.
- **Mutations require post-attack observation or a response leak.** A 2xx `PUT`/`PATCH` with
  no canary in the response and no usable follow-up `GET` is `UNVERIFIED` even if the
  endpoint is vulnerable. A 2xx `DELETE` whose follow-up `GET` still returns 2xx is treated
  as unchanged (`SAFE`) for the purpose of User A's data, even if other side effects
  occurred.
- **Mutation verification depends on the attacker canary being persisted.** Payload-carrying
  `PUT`/`PATCH` attacks inject a fresh attacker canary into a synthesized body field, or use
  the canary-marked strings from an explicit `.attackBody(...)` / `@OwnerAttack` payload.
  If the application ignores those fields, strips them, or stores them somewhere the
  follow-up `GET` does not serialize, ownercheck still compares other JSON fields against
  the baseline. When there is no attacker canary (bodyless mutations or an explicit payload
  with no marked string), a follow-up body that merely differs from the baseline is reported
  `UNVERIFIED`, because the difference cannot be attributed to the attack; only a
  `404`/`410` follow-up counts as proof.
- **Dynamic responses can hide or mimic changes.** With attacker-canary payloads, response
  fields such as timestamps or computed values do not affect verification. For bodyless
  mutations, any baseline/follow-up difference (for example a last-access timestamp) leads to
  `UNVERIFIED`, not `VULNERABLE`.
- **Follow-up `410` on bodyless mutations is treated as removed**; `404`/`410` after a
  payload-carrying mutation is also treated as changed. Other unexpected follow-up statuses
  are `UNVERIFIED`.
- **Collection POST is a creator, not a default attack target.** Mass assignment and
  business-logic flaws remain out of scope. `POST` routes with a path variable are
  attacked when a sibling `GET` exists.
- **Body and query ids.** Path variables, owner-like query names, `.ownerParam(...)`,
  and `*Id` fields injected into JSON bodies are tested. An id that uses an unexpected
  name can still be missed.
- **Public allowlists.** By default `@PublicEndpoint` and `.allowPublic(...)` produce
  `PUBLIC_ALLOWED` without sending a request. `.probePublic(true)` requests them as
  User B. Review every `PUBLIC_ALLOWED` finding.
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
- **Test instance state.** The extension calls
  `builder.seedFrom(testInstance).attackBodyFrom(testInstance)` on the first test instance,
  so `@OwnerSeed` and `@OwnerAttack` methods run against that instance. Annotated helper
  methods must be no-argument instance methods and their supplier exceptions are wrapped in
  `SeedSupplierException` (seeds) or `AttackBodySupplierException` (attack bodies).
  `@OwnerAttack` methods target `PUT`, `PATCH`, or `DELETE` and require an explicit
  `method`; explicit `.attackBody(...)` configuration registered before scanning wins for
  the same method and path template.
- **Include/exclude patterns match path templates.** Patterns are Ant-style and are matched
  against templates such as `/api/orders/{id}`, not against concrete requested URLs.
  `excludePaths` wins over `includePaths`. Parent resources used for nested seeding are not
  required to be inside `includePaths`, but they must still be discovered attack targets in
  the handler mapping.
- **Parallel execution is not coordinated.** Two audit classes running concurrently against
  the same application state and report directory can interfere with each other's data and
  overwrite reports. Run ownercheck audits sequentially or give each class an isolated
  context and report directory.
- **Failure gate timing.** Both gates run after all three reports are written and after
  `.afterAudit(...)` cleanup callbacks complete, and throw the same
  `OwnerCheckFailureException`; inspect `failure.report()` to see which gate tripped.
  `failOnVulnerabilities` defaults to `true` and trips only on `VULNERABLE` findings.
  `failOnUnverified` defaults to `false`; enable `.failOnUnverified(true)` to also fail when
  `unverifiedCount > 0`. `PUBLIC_ALLOWED` endpoints do not count as unverified. A project
  that leaves the coverage gate off must still review `unverifiedCount` itself.
- **CI output.** JSON, HTML, and SARIF are written locally. The `github-action` reads
  the JSON report, writes a job summary, and can fail on `VULNERABLE` findings. It does
  not post a pull-request comment by itself; `summarize.sh` can also write the summary to
  `OWNERCHECK_COMMENT_FILE` for a later workflow step to post. Maven Central is not
  published; there is no signed release, source/javadoc jar, or deploy workflow yet.
- **Regression-test generation.** `ownercheck-testgen` reads only the JSON report and
  emits self-contained JUnit classes that assert the recorded evidence. It does not
  reconstruct live MockMvc requests, seed payloads, or identity headers, so generated
  classes must be wired to the application's test setup before they replay the attack.

## 6. Remaining work

Measured Phase 2 results are in [`benchmarks.md`](benchmarks.md). Remaining limits:

- Spring Boot 2 / `javax` is unsupported. The RealWorld Boot 2.6 run failed with
  `ClassNotFoundException: AbstractMockHttpServletRequestBuilder`.
- `@Pattern` and other unlisted validators are not synthesized.
- HTML form MVC apps such as classic petclinic stay `UNVERIFIED` without JSON bodies.
- Vertical user-vs-admin checks and WebFlux are v2.
- There is no automatic transaction rollback.

Enable `.failOnUnverified(true)` or treat `UNVERIFIED` counts as a required manual
follow-up, and review every `PUBLIC_ALLOWED` and `SAFE` finding against the blind spots
above.

The plain-language explanation of the problem and solution is in
[`how-it-works.md`](how-it-works.md). The library security review is in
[`code-check.md`](code-check.md). The full list of missing features, library
improvements, and the coding-agent prompt is in [`roadmap.md`](roadmap.md).
