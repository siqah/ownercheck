# ownercheck

In-process BOLA/IDOR regression testing for Spring Boot.

`ownercheck` runs inside your existing JUnit 5 + `MockMvc` test suite. For each in-scope
endpoint it creates a record as **User A**, attacks the endpoint as **User B** using real
HTTP requests through `MockMvc`, and only reports `VULNERABLE` when there is concrete
evidence that User B read or changed User A's data. Results are written as JSON and HTML
reports, and the test fails by default when a vulnerability is confirmed.

> **Status: Phase 1.** The core library, Spring integration, and two sample applications
> are implemented and covered by tests. Real-repository benchmarks (Phase 2), test
> generation (Phase 3), and the GitHub Action (Phase 4) are not part of this phase.

## Module layout

| Module | Purpose |
| --- | --- |
| `ownercheck-core` | Framework-free models (`EndpointSpec`, `SeededResource`, `TestCase`, `Finding`, `AuditReport`), `AttackPlanner`, `LeakVerifier`, `ReportWriter`. Has **no Spring dependencies**. |
| `ownercheck-spring` | Spring Boot integration: endpoint discovery, fluent `OwnerCheck` builder, three-tier seeding, `MockMvc` attack executor, JUnit 5 extension, and annotations. |
| `samples/vulnerable-shop` | Sample app with planted BOLAs on order read/update/delete and a nested order-item read. Its audit test expects 4 `VULNERABLE` findings. |
| `samples/secure-shop` | Sample app with ownership checks. Its audit test expects 0 `VULNERABLE`, 5 `SAFE`, and 1 allowlisted public endpoint. |
| `docs/limitations.md` | Honest list of what Phase 1 does not cover, and how it fails safe. |

The reactor uses Java 17, Spring Boot `3.5.16` (BOM import only — not a parent), and
JUnit `5.12.2`. Modules planned for later phases (`ownercheck-testgen`, `github-action`)
are intentionally not present yet.

## Quick start

Add the test dependency:

```xml
<dependency>
  <groupId>io.ownercheck</groupId>
  <artifactId>ownercheck-spring</artifactId>
  <version>0.1.0-SNAPSHOT</version>
  <scope>test</scope>
</dependency>
```

If you annotate controller code in `src/main/java` with `@PublicEndpoint`, declare the
dependency with `compile` scope (or use the configuration allowlist instead) — see
`samples/vulnerable-shop`.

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
                .failOnVulnerabilities(true);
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
`OwnerCheckFailureException` **after** writing both reports, so a failing run still leaves
the evidence on disk.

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
mvn -pl samples/vulnerable-shop test    # expects 4 VULNERABLE findings, test passes via failOnVulnerabilities(false)
mvn -pl samples/secure-shop test        # expects 0 VULNERABLE, 5 SAFE, 1 PUBLIC_ALLOWED
```

Reports are written to:

- `samples/vulnerable-shop/target/ownercheck/ownercheck-report.json` and `.html`
- `samples/secure-shop/target/ownercheck/ownercheck-report.json` and `.html`

## What an audit does

1. **Discovery** reads `RequestMappingHandlerMapping` and keeps the endpoints that are in
   scope. `includePaths` / `excludePaths` match Ant-style patterns against path templates.
   Only `GET`, `PUT`, `PATCH`, and `DELETE` endpoints with at least one path variable are
   attacked, plus endpoints without path variables that declare a `@RequestParam` listed in
   `.ownerParam(...)`. `POST` is only ever used to create seed data. Other endpoints are
   ignored rather than guessed at.
2. **Public endpoints** are reported as `PUBLIC_ALLOWED` without seeding or attacking.
   They are declared with `@PublicEndpoint` on the controller method/class or with
   `.allowPublic(method, pathPattern)`.
3. **Seeding** creates a **fresh User A record per target endpoint**, so a `DELETE` test
   cannot destroy the record a `GET` test depends on. See "Three-tier seeding" below.
4. **Planning** emits stable tests in `GET` → `PUT` → `PATCH` → `DELETE` order. Because
   each target has its own seed, this order is about readable reports, not shared state.
5. **Attacking** sends the request as User B through `MockMvc` with the seed's parameter
   bindings. For mutations it also records a baseline User A `GET` before the attack and a
   follow-up User A `GET` after it.
6. **Verification** applies the rules below and records evidence and the HTTP status.
7. **Reporting** writes `ownercheck-report.json` and `ownercheck-report.html`, then enforces
   the failure gate when `failOnVulnerabilities` is enabled.

### Verification rules

| Status | When it is assigned |
| --- | --- |
| `VULNERABLE` (GET) | User B receives a 2xx response **and** its body contains one of User A's unique canaries. A generic `200 []` or a body without the canary is not a leak. |
| `VULNERABLE` (PUT/PATCH/DELETE) | User B receives a 2xx response **and** either the response leaks an owner canary, or User A's follow-up `GET` proves the resource changed: the attacker canary from the mutation payload now appears in User A's data, or the resource is no longer readable by its owner (`404`/`410` on follow-up after a `200` baseline). A bare 2xx is not enough. |
| `SAFE` | User B is blocked with `401`, `403`, or `404`; or a read returns 2xx with no owner canary; or a mutation returns 2xx while User A's follow-up `GET` shows the resource unchanged (for payload-carrying mutations, the attacker canary is absent; for bodyless mutations, the follow-up body matches the baseline). |
| `PUBLIC_ALLOWED` | The endpoint is annotated `@PublicEndpoint` or allowlisted with `.allowPublic(...)`. No request is sent. |
| `UNVERIFIED` | No seed could be created or bound, a generated payload was not possible, User A's follow-up state could not be observed (no sibling `GET`, non-2xx baseline, unexpected follow-up status, or a follow-up body that differs from the baseline without an attacker canary to attribute the change), or an unexpected status/error left the result inconclusive. The exact reason is stored as evidence. |

`verifiedCount = vulnerableCount + safeCount`. `PUBLIC_ALLOWED` and `UNVERIFIED` are
reported separately so uncovered endpoints are visible, not silently treated as passing.

### Three-tier seeding

| Tier | Source | Behaviour |
| --- | --- | --- |
| **1** | `.seed(method, path, supplier[, canaries])`, `@OwnerSeed` payload methods, or `@OwnerSeed` methods returning a `SeededResource` | Uses your payload/record. Canaries are the explicit set, or strings containing `CANARY` (case-insensitive) / starting with `OC-`. A direct `SeededResource` identifies its own target endpoint. Explicit configuration wins over annotated helpers for the same key. |
| **2** | Automatic creation via the matching `POST` collection endpoint | Synthesizes a schema-shaped JSON payload from the `@RequestBody` type, injects one generated `OC-CANARY-<hex>` into a non-server-controlled string field, leaves fields such as `id`, `ownerId`, `status`, `role`, timestamps, and `*Id` empty, and reads the new id from JSON `id`, `data.id`, or the `Location` header. Nested routes recursively seed their parent resource. |
| **3** | Nothing worked | The endpoint becomes `UNVERIFIED` with the concrete reason, for example `no POST endpoint found at /api/widgets`. |

`@OwnerSeed` payload recipes must target a `POST` endpoint. Seed payloads are sent as
User A with `Content-Type: application/json` (or the creator's declared consumes type).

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
| `.seedFrom(Object)` | Scans an object for `@OwnerSeed` methods (the extension does this automatically for the test instance). |
| `.reportTo(Path)` | Report directory. Defaults to `target/ownercheck`. |
| `.failOnVulnerabilities(boolean)` | Whether `run()` throws `OwnerCheckFailureException` when any `VULNERABLE` finding exists. Defaults to `true`. |
| `.appName(String)` | Name shown in reports. Falls back to `spring.application.name`, then `ownercheck`. |
| `.run()` | Runs the audit, writes reports, enforces the gate, and returns the `AuditReport`. |

All `request -> ...` parameters are `IdentityProvider` callbacks that add headers, cookies,
or other request customization to a `MockHttpServletRequestBuilder`; ownercheck does not
assume any particular authentication mechanism.

### Annotations and JUnit integration

- `@OwnerCheckTest` — registers `OwnerCheckExtension` on the test class.
- `OwnerCheckConfigurer` — implemented by the test class; its `configureOwnerCheck()` returns
  the configured `OwnerCheck.Builder`.
- `@OwnerSeed` — marks a no-argument helper returning either a payload object for a `POST`
  creator (with `endpoint` and `method`, default `"POST"`) or a ready-made `SeededResource`.
- `@PublicEndpoint(reason = "...")` — marks a controller method or class as intentionally
  public. It is reported as `PUBLIC_ALLOWED` and never attacked.
- `OwnerCheckExtension` — the JUnit 5 extension behind `@OwnerCheckTest`. It runs the audit
  once per class, calls `builder.seedFrom(testInstance)`, and resolves `AuditReport` test
  method parameters.

## Reports

Both files are written to the directory from `.reportTo(...)`:

- `ownercheck-report.json` — `schemaVersion`, `generatedAt`, `appName`, `summary`
  (`totalEndpoints`, `verifiedEndpoints`, `vulnerable`, `safe`, `publicAllowed`,
  `unverified`), and a `findings` array. Each finding carries `status`, `httpMethod`,
  `pathTemplate`, `requestSummary`, `responseStatus`, and `evidence`.
- `ownercheck-report.html` — self-contained HTML report. The verified/unverified counts and
  a coverage warning (when any endpoint is `UNVERIFIED`) are shown at the top, followed by
  findings grouped with status badges and evidence.

Example summary from `samples/vulnerable-shop`:

```json
{
  "totalEndpoints": 5,
  "verifiedEndpoints": 4,
  "vulnerable": 4,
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

Phase 1 deliberately favors honest `UNVERIFIED` findings over guesses. In particular, it
only detects **horizontal** cross-user access (User B against User A's data) on GET,
PUT, PATCH, and DELETE endpoints, and Tier 2 payload synthesis only handles simple DTOs.
There is **no automatic transaction rollback**: the fresh per-target seed is the isolation
mechanism, and attack requests really do mutate the test application's state.

See [`docs/limitations.md`](docs/limitations.md) for the full list, including query-scoped
and nested-route seeding constraints, allowlist risks, and coverage gaps.

## Roadmap

- **Phase 1 (this repository):** core audit library, Spring/MockMvc integration, samples,
  and reports.
- **Phase 2:** benchmarks against real repositories.
- **Phase 3:** `ownercheck-testgen`, generating audit tests from findings.
- **Phase 4:** `github-action`, publishing reports in CI.
