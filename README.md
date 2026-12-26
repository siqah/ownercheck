# ownercheck

In-process BOLA/IDOR regression testing for Spring Boot.

`ownercheck` runs inside your existing JUnit 5 + `MockMvc` test suite. For each in-scope
endpoint it creates a record as **User A**, attacks the endpoint as **User B** using real
HTTP requests through `MockMvc`, and only reports `VULNERABLE` when there is concrete
evidence that User B read or changed User A's data. Results are written as JSON, HTML,
and SARIF reports, and the test fails by default when a vulnerability is confirmed.

> **Status: 0.2.0-SNAPSHOT.** The library, samples,
> test generator, SARIF output, and GitHub Action are in this repository. Artifacts
> are installed locally with `mvn install`. They are not published to Maven Central.

## Module layout

| Module | Purpose |
| --- | --- |
| `ownercheck-annotations` | Compile-scope `@PublicEndpoint` annotation for application code. Annotation-only; does not depend on `ownercheck-core` or `ownercheck-spring`. |
| `ownercheck-core` | Framework-free models (`EndpointSpec`, `SeededResource`, `TestCase`, `Finding`, `AuditReport`), `AttackPlanner`, `LeakVerifier`, JSON/HTML/SARIF writers. Has **no Spring dependencies**; depends on `ownercheck-annotations`. |
| `ownercheck-spring` | Spring Boot integration: endpoint discovery, fluent `OwnerCheck` builder, three-tier seeding, `MockMvc` attack executor, JUnit 5 extension. |
| `ownercheck-testgen` | Reads `ownercheck-report.json` and writes one JUnit regression-test scaffold per `VULNERABLE` finding. |
| `github-action` | Reads the JSON report, writes a job summary, and can fail the job on confirmed leaks. |
| `samples/vulnerable-shop` | Sample app with planted BOLAs. Its audit test expects 10 endpoints, 9 `VULNERABLE`, 1 `PUBLIC_ALLOWED`. |
| `samples/secure-shop` | Sample app with ownership checks. Its audit test expects 10 endpoints, 0 `VULNERABLE`, 9 `SAFE`, 1 `PUBLIC_ALLOWED`. |
| `docs/how-it-works.md` | Simple explanation of the problem, the solution, and the implementation, with diagrams. |
| `docs/limitations.md` | Honest list of what ownercheck does not cover, and how it fails safe. |
| `docs/benchmarks.md` | Measured Phase 2 runs on real repositories. |
| `docs/code-check.md` | Library security and readability review. |
| `docs/roadmap.md` | What is done, what remains, and the coding-agent prompt. |

The reactor uses Java 17, Spring Boot `3.5.16` (BOM import only — not a parent), and
JUnit `5.12.2`. Spring Boot 2 / `javax` is not supported.

## Quick start

Add the test dependency:

```xml
<dependency>
  <groupId>io.ownercheck</groupId>
  <artifactId>ownercheck-spring</artifactId>
  <version>0.2.0-SNAPSHOT</version>
  <scope>test</scope>
</dependency>
```

Gradle:

```kotlin
testImplementation("io.ownercheck:ownercheck-spring:0.2.0-SNAPSHOT")
```

Install the snapshot locally first (`mvn install`). Maven Central is not published.

If you annotate controller code in `src/main/java` with `@PublicEndpoint`, depend on
`ownercheck-annotations` at compile scope, or use the configuration allowlist. The
sample shop depends on `ownercheck-core` so the annotation is on the reactor classpath.

Write a test that configures the audit and lets the extension inject the report:

```java
@SpringBootTest
@AutoConfigureMockMvc
@OwnerCheckTest
class OrderAuthorizationTest implements OwnerCheckConfigurer {

    @Autowired
    private MockMvc mockMvc;

    @Override
    public OwnerCheck.Builder configureOwnerCheck() {
        return OwnerCheck.with(mockMvc)
                .appName("my-shop")
                .userA("alice", request -> request.header("Authorization", "Bearer " + aliceToken))
                .userB("bob", request -> request.header("Authorization", "Bearer " + bobToken))
                .includePaths("/api/**")
                .excludePaths("/api/health", "/api/auth/**")
                .allowPublic("GET", "/api/products/{id}")
                .reportTo(Path.of("target", "ownercheck"))
                .failOnVulnerabilities(true)
                .failOnUnverified(true);
    }

    @Test
    void hasNoCrossUserDataLeaks(AuditReport report) {
        assertFalse(report.hasVulnerabilities());
        assertEquals(0, report.unverifiedCount(), "every in-scope endpoint should be verified");
    }
}
```

The audit runs **once per test class**, before the first test method. Test methods can
declare an `AuditReport` parameter to inspect the same result. With
`failOnVulnerabilities(true)` (the default) the extension throws
`OwnerCheckFailureException` when a vulnerability is confirmed; with
`failOnUnverified(true)` it also throws when any in-scope endpoint is `UNVERIFIED`.
Both gates run **after** writing all three reports, so a failing run still leaves the evidence
on disk.

You can also skip the extension and call the builder directly:

```java
AuditReport report = OwnerCheck.with(mockMvc, handlerMapping)
        .userA("alice", request -> request.header("Authorization", "Bearer " + aliceToken))
        .userB("bob", request -> request.header("Authorization", "Bearer " + bobToken))
        .includePaths("/api/**")
        .seed("POST", "/api/orders", () -> Map.of("note", "CANARY-ORDER-1"))
        .run();
```

## Running the samples

From the repository root:

```bash
mvn clean test
mvn -pl samples/vulnerable-shop test    # expects 9 VULNERABLE findings, test passes via failOnVulnerabilities(false)
mvn -pl samples/secure-shop test        # expects 0 VULNERABLE, 9 SAFE, 1 PUBLIC_ALLOWED
```

Reports are written to:

- `samples/vulnerable-shop/target/ownercheck/ownercheck-report.json`, `.html`, and `.sarif`
- `samples/secure-shop/target/ownercheck/ownercheck-report.json`, `.html`, and `.sarif`

## What an audit does

1. **Discovery** reads `RequestMappingHandlerMapping` and keeps the endpoints that are in
   scope. `includePaths` / `excludePaths` match Ant-style patterns against path templates.
   In-scope targets are `GET`, `PUT`, `PATCH`, and `DELETE` routes with a path variable,
   collection `GET` lists such as `GET /api/orders`, query-only routes whose parameter
   looks like an id or was declared with `.ownerParam(...)`, and `POST` routes that
   carry a foreign resource id when a sibling `GET` exists. Other endpoints are ignored
   rather than guessed at. Discovery reads mapping annotations from implemented
   interfaces, so OpenAPI-generated APIs are visible.
2. **Public endpoints** are reported as `PUBLIC_ALLOWED`. By default they are not
   attacked. `.probePublic(true)` requests them as User B and upgrades a canary leak
   to `VULNERABLE`.
3. **Seeding** creates a **fresh User A record per target endpoint**, so a `DELETE` test
   cannot destroy the record a `GET` test depends on. See "Three-tier seeding" below.
4. **Planning** emits stable tests in `GET` → `PUT` → `PATCH` → `DELETE` order. Because
   each target has its own seed, this order is about readable reports, not shared state.
5. **Attacking** sends the request as User B through `MockMvc` with the seed's parameter
   bindings. For mutations it also records a baseline User A `GET` before the attack and a
   follow-up User A `GET` after it.
6. **Verification** applies the rules below and records evidence and the HTTP status.
7. **Reporting** writes `ownercheck-report.json`, `ownercheck-report.html`, and
   `ownercheck-report.sarif`, then enforces the configured failure gates
   (`failOnVulnerabilities`, `failOnUnverified`).

### Verification rules

| Status | When it is assigned |
| --- | --- |
| `VULNERABLE` (GET) | User B receives a 2xx response **and** its body contains one of User A's unique canaries, or User B's body matches User A's private representation of the same resource. A generic `200 []` is not a leak. |
| `VULNERABLE` (PUT/PATCH/DELETE/POST-with-id) | User B receives a 2xx response **and** either the response leaks an owner canary, or User A's follow-up `GET` proves the resource changed: the attacker canary from the mutation payload now appears in User A's data, a baseline field diff shows an unauthorized change, or the resource is no longer readable by its owner (`404`/`410` on follow-up after a `200` baseline). A bare 2xx is not enough. |
| `SAFE` | User B is blocked with a configured denial status (default `401`, `403`, or `404`); or a read returns 2xx with no owner canary and no matching private representation; or a mutation returns 2xx while User A's follow-up `GET` shows the resource unchanged. |
| `PUBLIC_ALLOWED` | The endpoint is annotated `@PublicEndpoint` or allowlisted with `.allowPublic(...)`. Default runs send no request. |
| `UNVERIFIED` | No seed could be created or bound, a seed could not be verified as User A (non-2xx response, empty body, or missing seed canary), no payload could be built for a mutation (auto-synthesis failed, or an explicit attack body supplier threw or returned `null`), User A's follow-up state could not be observed (no sibling `GET` or collection `GET`, non-2xx baseline, unexpected follow-up status, or a follow-up body that differs from the baseline without an attacker canary to attribute the change), or an unexpected status/error left the result inconclusive. The exact reason is stored as evidence. |

`verifiedCount = vulnerableCount + safeCount`. `PUBLIC_ALLOWED` and `UNVERIFIED` are
reported separately so uncovered endpoints are visible, not silently treated as passing.
Enable `.failOnUnverified(true)` to make any `UNVERIFIED` endpoint fail the run; it
defaults to `false` so existing suites are not broken by coverage gaps. When both gates
are enabled, `OwnerCheckFailureException` reports both the vulnerability and unverified
counts, and `failure.report()` exposes the full `AuditReport`.

### Three-tier seeding

| Tier | Source | Behaviour |
| --- | --- | --- |
| **1** | `.seed(method, path, supplier[, canaries])`, `@OwnerSeed` payload methods (optionally with `query = {...}`), or `@OwnerSeed` methods returning a `SeededResource` | Uses your payload/record. Canaries are the explicit set, or strings containing `CANARY` (case-insensitive) / starting with `OC-`. Nested Tier 1 payloads can reference generated parent ids with `{bindingName}` placeholders in string values. A direct `SeededResource` identifies its own target endpoint and is re-read as User A before the attack; if that verification fails it is `UNVERIFIED`. Explicit configuration (including `.seedQuery(...)`) wins over annotated helpers for the same key. |
| **2** | Automatic creation via the matching `POST` collection endpoint | Synthesizes a schema-shaped JSON payload from the `@RequestBody` type, injects one generated `OC-CANARY-<hex>` into a normal string field, honors common bean-validation constraints, required discriminator fields, `@JsonNaming`, getters, and constructor-based DTO shapes, leaves optional server-controlled fields such as `id`, `ownerId`, `status`, `role`, timestamps, and `*Id` empty, including boxed numeric ids such as `Integer id`, and reads the new id from JSON `id`, `uuid`, `orderId`, the target's last path-variable (or only query-parameter) name, `data.id`, or the `Location` header. `.idPath(...)` and `.idBindings(...)` override extraction for nested or composite shapes. Nested routes recursively seed their parent resource. Before each attack, a created seed is re-read as User A when a GET is available. |
| **3** | Nothing worked | The endpoint becomes `UNVERIFIED` with the concrete reason, for example `no POST endpoint found at /api/widgets`. |

`@OwnerSeed` payload recipes must target a `POST` endpoint. Seed payloads are sent as
User A with `Content-Type: application/json` (or the creator's declared consumes type).
If the creating `POST` requires query parameters, ownercheck discovers them from
`@RequestParam` and sends configured or derived values; see "Creation query parameters"
below.

When a Tier 1 seed is a ready-made `SeededResource`, ownercheck does not trust it blindly.
Before attacking, it sends a `GET` as User A to the target endpoint (or to the sibling `GET`
at the same path template when the target is a mutation). The response must be `2xx` and
contain at least one of the seed's canary values. If there is no such `GET`, the read fails,
the body is empty, or no canary appears, no attack is sent and the endpoint is `UNVERIFIED`
with the exact reason.

### Parent ids in Tier 1 payloads

For nested creators such as `POST /api/orders/{orderId}/items`, the parent order is seeded
first and its generated bindings are known before the child payload is sent. Tier 1 recipe
payloads can reference those bindings inside string values with `{bindingName}` placeholders,
including nested objects, lists, arrays, and maps:

```java
OwnerCheck.with(mockMvc)
    .seed("POST", "/api/orders/{orderId}/items", () -> Map.of(
        "orderId", "{orderId}",
        "label", "CANARY-ITEM-{orderId}"))
    .run();
```

Substitution is single-pass and runs **before** canary detection and serialization, so
`"CANARY-ITEM-{orderId}"` registers the exact string that is sent as the canary. Unknown
tokens are left literal. Substitution applies to Tier 1 payload recipes only; direct
`SeededResource` values, Tier 2 synthesis, and `.seedQuery(...)` values are unchanged. If
a recipe was registered with explicit canary values (`.seed(..., Set<String>)`), that set
is used as-is and is not rewritten by placeholder substitution.

### Automatic payload synthesis

Tier 2 payloads (and automatic mutation attack bodies) are built from the endpoint's
`@RequestBody` type without invoking application code. Ownercheck understands:

- instance fields (including inherited fields, skipping `static`, `transient`, synthetic,
  and `@JsonIgnore` fields), getters, and constructor parameters for `@JsonCreator` or
  single-public-constructor DTOs;
- field/getter/constructor-parameter `@JsonProperty`, including `required = true`, and
  class-level `@JsonNaming` with the standard Jackson naming strategies;
- common `jakarta.validation.constraints` (and `javax.validation.constraints`) annotations:
  `@NotNull`, `@NotBlank`, `@NotEmpty`, `@Size`, `@Min`, `@Max`, `@Positive`,
  `@PositiveOrZero`, `@Negative`, `@NegativeOrZero`, and `@Email`.

Constraints are read by annotation name, so the library adds no runtime validation
dependency. Required server-controlled fields (for example `@NotNull String type`) are no
longer left blank: strings get the canary (or an email/URL-shaped canary when appropriate),
enums get their first constant, and booleans/numbers get a valid value. Strings that must be
shortened for `@Size(max = ...)` register the exact value that was sent; if a shortened
canary would be shorter than 8 characters, synthesis fails and the endpoint is `UNVERIFIED`
instead of using a weak canary. Collections and arrays with a minimum size are populated
with that many synthesized elements. Unsatisfiable constraints or unsupported shapes fail
with a clear reason and become `UNVERIFIED`; use `.seed(...)` / `@OwnerSeed` when a request
needs exact values the generator cannot know (for example a discriminator restricted to an
enum of strings).

### Creation query parameters

Some creating `POST` endpoints require query parameters such as
`POST /api/orders?tenantId=acme`. Ownercheck discovers named `@RequestParam`
declarations, including whether they are required (`required = false`, a
`defaultValue`, or an `Optional` parameter makes one optional) and their Java types.

Configure values for a creating endpoint with `.seedQuery(...)`:

```java
OwnerCheck.with(mockMvc)
    .seedQuery("POST", "/api/orders", Map.of("tenantId", "acme"))
    .run();
```

Or declare them alongside an `@OwnerSeed` payload helper. Each entry uses
`name=value` syntax and is split on the first `=`:

```java
@OwnerSeed(endpoint = "/api/orders", query = {"tenantId=acme", "scope=team=a"})
Object orderPayload() {
    return Map.of("label", "OC-CANARY-order");
}
```

Values are resolved per parameter in this order:

1. explicit `.seedQuery(...)` configuration (or `@OwnerSeed(query = ...)`; explicit
   `.seedQuery(...)` wins for the same creating endpoint);
2. a creator path-variable or parent-resource binding with the same name, for nested
   routes such as `POST /api/orgs/{orgId}/orders?orgId=...`;
3. for **Tier 2 only**, a safe type default for a remaining required parameter:
   `String` → `ownercheck`, numbers → `1` (or `1.0`), booleans → `true`, chars → `a`,
   enums → their first constant, and UUID/date-time types → current values.

Optional query parameters are omitted unless configured or matched by a binding.
Tier 1 seeds fail before sending the `POST` when a required creator query parameter is
still missing, and report the exact missing names as `UNVERIFIED`; Tier 2 fails clearly
when a required parameter's type cannot be synthesized. Creator query values are also
bound to same-named query parameters on the target route, so query-scoped targets work
without a separate `.idBindings(...)` mapping.

### Flexible id extraction

Creation responses do not always put the new id in a root `id` field. By default ownercheck
tries the JSON paths `id`, `uuid`, `orderId`, the target's last path-variable name (or its
only query-parameter name), and `data.id`, then falls back to the last path segment of the
`Location` header.

For nested or non-standard responses, configure a JSON path:

```java
OwnerCheck.with(mockMvc)
    .idPath("data.item.id")                            // global default for every target
    .idPath("/api/orders/{id}", "data.order.id")      // per-target override
    .run();
```

Paths are dotted field names with optional non-negative array indexes, such as
`data.items[0].id`; wildcards, filters, and expressions are not supported. A per-target
`.idPath(...)` wins over the global one. When a path is configured, only that JSON path is
tried (no silent fallback to other keys or `Location`); if it is missing or not a non-blank
scalar, seeding is reported `UNVERIFIED` with the exact path.

For routes that need several values from the same creation response, map target parameter
names to JSON paths:

```java
OwnerCheck.with(mockMvc)
    .idBindings("/api/composite/{id}", Map.of(
        "id", "data.recordId",
        "tenantId", "data.tenantId",
        "scopeId", "data.scopeId"))
    .run();
```

Every mapped key must be a path variable or query parameter of the target, and every mapped
path must resolve to a non-blank scalar; otherwise seeding is `UNVERIFIED` with the missing
mapping or parameter named.

### Explicit mutation payloads

When automatic attack payload synthesis cannot build a body for a `PUT`, `PATCH`, or
`DELETE` target, or when a specific payload is desired, supply one explicitly:

```java
OwnerCheck.with(mockMvc)
    .userA(request -> request.header("Authorization", "Bearer " + aliceToken))
    .userB(request -> request.header("Authorization", "Bearer " + bobToken))
    .attackBody("PUT", "/api/orders/{id}", () -> Map.of("note", "OC-ATTACK-CANARY-1"))
    .run();
```

Or annotate a no-argument helper method on the test class:

```java
@OwnerAttack(endpoint = "/api/orders/{id}", method = "PUT")
Object attackOrder() {
    return Map.of("note", "OC-ATTACK-CANARY-2");
}
```

- An explicit body **always wins over automatic synthesis** for the same HTTP method and
  path template. `.attackBody(...)` configuration wins over `@OwnerAttack` for the same key.
- The body is serialized as JSON with the endpoint's declared consumes type (default
  `application/json`).
- Strings containing `CANARY` (case-insensitive) or starting with `OC-` become attacker
  canaries. If User A's follow-up `GET` contains one, the mutation is `VULNERABLE`.
- If the supplier throws or returns `null`, the endpoint is `UNVERIFIED` with the exact
  reason. ownercheck does not silently fall back to automatic synthesis.
- `@OwnerAttack` methods must be no-argument instance methods and target `PUT`, `PATCH`, or
  `DELETE`; `GET` and `POST` are rejected.

### Isolation and cleanup

Ownercheck creates a fresh User A seed for each target endpoint, so one attack cannot
destroy the data another test depends on, but it does **not** restore application state
automatically. `PUT`, `PATCH`, and `DELETE` requests really mutate the application, and
created records remain afterward. Register an optional cleanup callback to remove test data
or reset external state:

```java
OwnerCheck.with(mockMvc)
    .userA("alice", request -> request.header("Authorization", "Bearer " + aliceToken))
    .userB("bob", request -> request.header("Authorization", "Bearer " + bobToken))
    .afterAudit(report -> cleanupTestData())
    .run();
```

Callbacks run once per `.run()` in registration order **after** the JSON, HTML, and SARIF reports
are written and **before** the configured failure gates throw, so cleanup still happens when
`.failOnVulnerabilities(true)` or `.failOnUnverified(true)` fails the test. The callback
receives the completed `AuditReport` (or `null` if an unexpected failure happened before a
report could be built). If a cleanup callback throws while an audit or gate failure is
already propagating, the cleanup exception is attached as suppressed so the original failure
is preserved; if cleanup alone fails, `run()` throws an `IllegalStateException` wrapping it.

Annotating the test with Spring's `@Transactional` can also roll back database writes at the
end of the test, but only when rollback is actually safe:

- **Safe for simple synchronous MockMvc tests** whose controller and service writes all
  participate in the test-managed transaction (for example, JPA repositories using the same
  transaction-bound `EntityManager`).
- **Not safe when the application commits independently**, for example with
  `Propagation.REQUIRES_NEW`, `TransactionTemplate`, `@Async` or other threads, manual JDBC
  connections, or persistence through a non-transactional store (files, HTTP calls, caches,
  in-memory maps, message brokers). Those writes survive rollback.
- **Even when rollback works, it changes test fidelity.** Uncommitted writes can hide
  flush/commit-time validation or database errors and can make the audit behave differently
  from production. Prefer explicit `.afterAudit(...)` cleanup when you need realistic
  commits; either way, use an isolated test database or container.

`ownercheck-testgen` emits self-contained regression-test scaffolds that assert recorded
evidence; it does not reconstruct live MockMvc requests or identity headers. Wire the
generated class to your application's test setup before treating it as a replay test.
The GitHub Action writes a job summary and optional comment file, but does not post PR
comments itself.

## Configuration API

| Method | Description |
| --- | --- |
| `OwnerCheck.with(mockMvc)` | Creates a builder. Discovers `RequestMappingHandlerMapping` from the dispatcher's `WebApplicationContext`. |
| `OwnerCheck.with(mockMvc, handlerMapping)` | Same, with an explicitly injected handler mapping (needed when several exist). |
| `.userA(id, request -> ...)` / `.userA(request -> ...)` | Configures User A, the owner of seeded data. The 1-arg form uses display id `user-a`. |
| `.userB(id, request -> ...)` / `.userB(request -> ...)` | Configures User B, the attacker. The 1-arg form uses display id `user-b`. |
| `.includePaths(String...)` | Replaces the default `/**` include patterns. Matched against path templates. |
| `.excludePaths(String...)` | Adds patterns to exclude. |
| `.allowPublic(method, pathPattern)` | Allowlists an endpoint as public (`PUBLIC_ALLOWED`). `method` accepts `HttpMethod` or a string such as `"GET"`. |
| `.ownerParam(String...)` | Declares owner-scoped query parameter names, bringing matching query-only endpoints into scope. |
| `.seed(method, path, supplier)` / `.seed(..., Set<String> canaries)` | Registers a Tier 1 payload recipe for a `POST` creator. |
| `.seedQuery(method, path, Map<String, String> queryParams)` | Registers query-parameter values for a `POST` creator, applied to Tier 1 and Tier 2 creation. Overrides `@OwnerSeed(query = ...)`. |
| `.seedFrom(Object)` | Scans an object for `@OwnerSeed` methods (the extension does this automatically for the test instance). |
| `.idPath(String jsonPath)` | Sets the default JSON path for reading the created id from creation responses, replacing built-in key and `Location` fallbacks. Supports dotted fields and array indexes. |
| `.idPath(String pathTemplate, String jsonPath)` | Sets the id JSON path for one target path template, overriding the global `.idPath(String)`. |
| `.idBindings(String pathTemplate, Map<String, String> parameterToJsonPath)` | Maps target path-variable/query-parameter names to JSON paths in the creating response when the target needs several values from one creation response. |
| `.attackBody(method, path, supplier)` | Registers an explicit JSON body for a `PUT`, `PATCH`, or `DELETE` attack. Overrides automatic payload synthesis; the supplier runs lazily per target endpoint. |
| `.attackBodyFrom(Object)` | Scans an object for `@OwnerAttack` methods (the extension does this automatically for the test instance). |
| `.reportTo(Path)` | Report directory. Direct `.run()` defaults to `target/ownercheck`. `@OwnerCheckTest` uses `target/ownercheck/<TestClass>` unless `reportTo` was called. |
| `.mergeReports(boolean)` | Merge this run into an existing JSON report in the same directory. Defaults to `false`. |
| `.followRedirects(boolean)` | Follow HTTP 3xx `Location` responses, up to three hops. Defaults to `false`. |
| `.probePublic(boolean)` | Request allowlisted public endpoints as User B. Defaults to `false`. |
| `.probeUnauthenticated(boolean)` | Repeat each attack with no credentials. An anonymous canary leak is `VULNERABLE`. Defaults to `false`. |
| `.includeCollectionLists(boolean)` | Include collection GET lists. Defaults to `true`. |
| `.denyStatuses(int...)` | HTTP statuses treated as authorization denials. Defaults to 401, 403, and 404. |
| `.failOnVulnerabilities(boolean)` | Whether `run()` throws `OwnerCheckFailureException` when any `VULNERABLE` finding exists. Defaults to `true`. Reports are written before the exception is thrown. |
| `.failOnUnverified(boolean)` | Whether `run()` throws `OwnerCheckFailureException` when any in-scope endpoint is `UNVERIFIED`. Defaults to `false`. Reports are written before the exception is thrown. |
| `.afterAudit(Consumer<AuditReport>)` | Registers a cleanup callback invoked once per `run()` after reports are written and before failure gates throw. Callbacks run in registration order and receive the completed report (or `null` if the audit fails before a report exists). |
| `.appName(String)` | Name shown in reports. Falls back to `spring.application.name`, then `ownercheck`. |
| `.run()` | Runs the audit, writes reports, enforces the configured failure gates, and returns the `AuditReport`. |

All `request -> ...` parameters are `IdentityProvider` callbacks that add headers, cookies,
or other request customization to a `MockHttpServletRequestBuilder`; ownercheck does not
assume any particular authentication mechanism.

### Annotations and JUnit integration

- `@OwnerCheckTest` — registers `OwnerCheckExtension` on the test class.
- `OwnerCheckConfigurer` — implemented by the test class; its `configureOwnerCheck()` returns
  the configured `OwnerCheck.Builder`.
- `@OwnerSeed` — marks a no-argument helper returning either a payload object for a `POST`
  creator (with `endpoint`, `method` defaulting to `"POST"`, and optional `query = {"name=value"}`)
  or a ready-made `SeededResource`.
- `@OwnerAttack` — marks a no-argument helper returning an explicit attack body for a
  `PUT`, `PATCH`, or `DELETE` target (`endpoint` and required `method`).
- `@PublicEndpoint(reason = "...")` — marks a controller method or class as intentionally
  public. It is reported as `PUBLIC_ALLOWED`. Default runs do not attack it;
  `.probePublic(true)` does.
- `OwnerCheckExtension` — the JUnit 5 extension behind `@OwnerCheckTest`. It runs the audit
  once per class, calls `builder.seedFrom(testInstance).attackBodyFrom(testInstance)`, and
  resolves `AuditReport` test method parameters.

## Reports

These files are written to the directory from `.reportTo(...)`:

- `ownercheck-report.json` — `schemaVersion`, `generatedAt`, `appName`, `summary`
  (`totalEndpoints`, `verifiedEndpoints`, `vulnerable`, `safe`, `publicAllowed`,
  `unverified`), and a `findings` array. Each finding carries `status`, `httpMethod`,
  `pathTemplate`, `requestSummary`, `responseStatus`, and `evidence`.
- `ownercheck-report.html` — self-contained HTML report. The verified/unverified counts and
  a coverage warning (when any endpoint is `UNVERIFIED`) are shown at the top, followed by
  findings listed with status badges, HTTP status, and evidence.
- `ownercheck-report.sarif` — SARIF 2.1.0 log for CI code scanning.

Generate regression test scaffolds from a report (build the runnable CLI jar first):

```bash
mvn -q -pl ownercheck-testgen -am package -DskipTests
java -jar ownercheck-testgen/target/ownercheck-testgen-0.2.0-SNAPSHOT.jar \
  samples/vulnerable-shop/target/ownercheck/ownercheck-report.json \
  target/generated-ownercheck-tests
```

The generated classes assert the recorded finding evidence. They are starting points for
your own MockMvc regression tests; connect them to your application's test setup and
identities before relying on them as live request replays.

Example summary from `samples/vulnerable-shop`:

```json
{
  "totalEndpoints": 10,
  "verifiedEndpoints": 9,
  "vulnerable": 9,
  "safe": 0,
  "publicAllowed": 1,
  "unverified": 0
}
```

Example finding:

```json
{
  "status": "VULNERABLE",
  "httpMethod": "PUT",
  "pathTemplate": "/api/orders/{id}",
  "requestSummary": "PUT /api/orders/102 as bob",
  "responseStatus": 200,
  "evidence": "User A's follow-up GET contained attacker canary 'OC-ATTACK-…' after User B's HTTP 200 request (owner canary 'OC-CANARY-…')"
}
```

## Known limitations

ownercheck favors honest `UNVERIFIED` findings over guesses. It detects **horizontal**
cross-user access (User B against User A's data). Vertical user-vs-admin checks and
WebFlux are v2. Tier 2 payload synthesis handles simple DTOs with common
validation/naming annotations, including `@Size` and `@NotNull`, but not `@Pattern`,
builders, custom serializers, or arbitrary discriminator semantics (use `.seed(...)` /
`@OwnerSeed` or `.attackBody(...)` / `@OwnerAttack` when a payload must be exact).
Spring Boot 2 / `javax` is not supported. There is **no automatic transaction
rollback**: the fresh per-target seed is the isolation mechanism, attack requests
really do mutate the test application's state, and `.afterAudit(...)` is the opt-in
cleanup hook. A test-level `@Transactional` annotation only rolls back writes that
share the test transaction; see "Isolation and cleanup" for when that is safe.

See [`docs/limitations.md`](docs/limitations.md) for the full list, including query-scoped
and nested-route seeding constraints, allowlist risks, and coverage gaps.

## Roadmap

- **Done in this repository:** core audit library, Spring/MockMvc integration, samples,
  reports, SARIF, `ownercheck-testgen`, GitHub Action, and measured Phase 2 runs in
  [`docs/benchmarks.md`](docs/benchmarks.md).
- **Not published:** Maven Central artifacts.
- **v2:** vertical user-vs-admin checks and WebFlux.

Start with [`docs/how-it-works.md`](docs/how-it-works.md) for the problem, the solution,
and the implementation diagrams. Missing features, improvement priorities, and the
coding-agent implementation prompt are in [`docs/roadmap.md`](docs/roadmap.md).
