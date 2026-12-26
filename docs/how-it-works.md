# How ownercheck works

This page is for anyone reading the project for the first time. It explains the
problem, why it is serious, how ownercheck solves it, and how the code is put
together.

You do not need to know Spring internals to follow this page.

## 1. The problem in one sentence

A logged-in user can open, change, or delete **someone else's** record just by
changing an id in the URL.

That bug is called **BOLA** (Broken Object Level Authorization) or **IDOR**
(Insecure Direct Object Reference).

## 2. A simple example

Alice owns order `101`. Bob owns order `102`. Both users are logged in.

```text
Alice asks:  GET /api/orders/101     -> Alice's order     (normal)
Bob asks:    GET /api/orders/101     -> Alice's order     (bug)
```

Bob did not hack a password. He only changed the number at the end of the URL.

```mermaid
sequenceDiagram
    actor Alice
    actor Bob
    participant API as Shop API
    participant DB as Orders

    Alice->>API: GET /api/orders/101 with Alice login
    API->>DB: load order 101
    DB-->>API: Alice's order
    API-->>Alice: 200 Alice's data

    Bob->>API: GET /api/orders/101 with Bob login
    API->>DB: load order 101
    Note over API: No check that Bob owns order 101
    DB-->>API: Alice's order
    API-->>Bob: 200 Alice's data leaked
```

## 3. Why this bug is bad

This is one of the most common API bugs because the app often checks only
"is this person logged in?" and forgets "does this person own this record?"

| What goes wrong | Why it hurts |
| --- | --- |
| Read leak | Bob can see Alice's orders, addresses, invoices, or messages |
| Change leak | Bob can edit Alice's data |
| Delete leak | Bob can destroy Alice's records |
| Nested leak | Bob can open `/orders/101/items/9` even if the order list looks safe |
| Silent bug | The happy-path test still passes: Alice can read Alice's order |

A normal developer test often looks like this:

```mermaid
flowchart LR
    A[Alice logs in] --> B[Alice creates an order]
    B --> C[Alice reads her own order]
    C --> D[Test passes]
    D --> E[Nobody tried Bob reading Alice's order]
```

The test proves authentication works. It does not prove authorization works.

## 4. What a safe API does

A safe handler loads the record, then checks the owner before returning or
changing anything. If Bob asks for Alice's order, the API should refuse.

```mermaid
flowchart TD
    A[Request arrives with login and record id] --> B{Is the user logged in?}
    B -->|No| C[Return 401]
    B -->|Yes| D[Load the record]
    D --> E{Does this user own the record?}
    E -->|No| F[Return 403 or 404]
    E -->|Yes| G[Return or change the record]
```

`samples/secure-shop` follows this pattern. `samples/vulnerable-shop` skips the
owner check on purpose, so ownercheck has a real bug to catch.

## 5. How ownercheck solves it

ownercheck runs **inside** the application's own test suite. It does not guess
from source code. It sends real requests and looks for proof.

The proof is a **canary**: a unique marker string placed in Alice's record, such
as `OC-CANARY-064076b306bc`. If Bob's response contains that exact marker, the
data leaked.

```mermaid
flowchart TD
    A[Start ownercheck in a JUnit test] --> B[Find API endpoints]
    B --> C{Is the endpoint marked public?}
    C -->|Yes| D[Report PUBLIC_ALLOWED]
    C -->|No| E[Create a record as User A with a canary]
    E --> F{Could a record be created?}
    F -->|No| G[Report UNVERIFIED with the reason]
    F -->|Yes| H[Call the same endpoint as User B]
    H --> I{Did User B get User A's canary or change User A's record?}
    I -->|Yes| J[Report VULNERABLE]
    I -->|No, request blocked| K[Report SAFE]
    I -->|Unclear| G
```

### The four report results

| Result | Meaning in plain language |
| --- | --- |
| `VULNERABLE` | User B reached User A's data, and ownercheck has proof |
| `SAFE` | User B was blocked, or no User A canary appeared |
| `PUBLIC_ALLOWED` | The developer marked the route as intentionally public |
| `UNVERIFIED` | ownercheck could not run a trustworthy check, so it refuses to say "safe" |

A green-looking report is not enough. Always read the **verified vs unverified**
counts at the top.

After writing the reports, ownercheck can fail the test in two ways:

- `failOnVulnerabilities(true)` (on by default) fails when any finding is `VULNERABLE`.
- `failOnUnverified(true)` (off by default) fails when any endpoint is `UNVERIFIED`, so a
  coverage hole cannot pass silently.

## 6. How the solution is implemented

The project is split so the core rules stay simple, and Spring-specific work
stays in one module.

```mermaid
flowchart TB
    subgraph tests [Your JUnit test]
        T[OwnerCheck.with mockMvc]
    end

    subgraph spring [ownercheck-spring]
        D[Discover endpoints]
        S[Seed User A data]
        X[Attack as User B with MockMvc]
    end

    subgraph core [ownercheck-core]
        P[Plan GET before PUT/PATCH/DELETE]
        V[Verify leak with canary or state change]
        R[Write JSON, HTML, and SARIF reports]
    end

    T --> D --> S --> P --> X --> V --> R
```

### Step-by-step flow

```mermaid
sequenceDiagram
    participant Test as JUnit test
    participant OC as ownercheck
    participant App as Your Spring app

    Test->>OC: configure User A, User B, paths
    OC->>App: read controller mappings
    OC->>App: POST a new record as User A
    App-->>OC: new id plus canary in the stored data
    OC->>App: GET/PUT/PATCH/DELETE as User B using User A's id
    App-->>OC: status and body
    OC->>OC: look for User A canary or a real state change
    OC-->>Test: AuditReport plus JSON/HTML/SARIF files
```

### What each module does

| Module | Job | Why it is separate |
| --- | --- | --- |
| `ownercheck-annotations` | Compile-scope `@PublicEndpoint` for production code | Annotation-only artifact; avoids a dependency on core or the test library |
| `ownercheck-core` | Models, attack order, leak rules, reports | Pure Java, easy to test, no Spring |
| `ownercheck-spring` | Find routes, log in as two users, seed data, send MockMvc requests | Talks to Spring Boot tests |
| `ownercheck-testgen` | Turn confirmed leaks into JUnit regression-test scaffolds | Keeps a fixed bug from coming back while you wire the test to your app |
| `github-action` | Summarize a report in CI | Fails a job when a leak is confirmed |
| `samples/vulnerable-shop` | Demo app with planted bugs | Shows that ownercheck catches real leaks |
| `samples/secure-shop` | Demo app with owner checks | Shows that ownercheck does not invent bugs |

### How a GET leak is proven

ownercheck does **not** treat every `200 OK` as a bug. A public list or an empty
body is not proof.

```mermaid
flowchart TD
    A[User B GET response] --> B{Status 2xx?}
    B -->|No, 401/403/404| C[SAFE]
    B -->|No, other status| D[UNVERIFIED]
    B -->|Yes| E{Does the body contain User A's canary or match User A's private representation?}
    E -->|Yes| F[VULNERABLE]
    E -->|No| G[SAFE: no proven leak]
```

### How a PUT / PATCH / DELETE leak is proven

A mutating request can succeed without returning Alice's data. ownercheck
therefore checks Alice's record again after Bob's request. To build the request
body it first tries automatic synthesis from the endpoint's request DTO. If that
is not possible, or if an explicit body was registered with `.attackBody(...)`
or `@OwnerAttack`, the explicit body is used instead and wins over automatic
synthesis.

```mermaid
flowchart TD
    A[User A reads the record first] --> B[User B sends PUT, PATCH, or DELETE]
    B --> C{Was User B blocked with 401/403/404?}
    C -->|Yes| D[SAFE]
    C -->|No, 2xx| E[User A reads the record again]
    E --> F{Did Alice's record change or disappear?}
    F -->|Yes| G[VULNERABLE]
    F -->|No| H[SAFE]
    F -->|Could not observe| I[UNVERIFIED]
```

### How seed data is created

Every app stores data differently, so ownercheck tries three options in order:

```mermaid
flowchart TD
    A[Need a User A record] --> B{Did the developer provide a seed?}
    B -->|Yes| C[Use that seed]
    B -->|No| D{Can ownercheck POST a new record?}
    D -->|Yes| E[Create it and capture the id]
    D -->|No| F[Mark UNVERIFIED and explain why]
```

Every seed is re-read as User A before the attack when a GET is available: ownercheck
sends a `GET` as User A to the target endpoint (or the sibling `GET` for a mutation
target) and requires a 2xx response containing at least one of the seed's canary values.
If the record is missing, the read fails, the body is empty, or no canary appears, the
endpoint is `UNVERIFIED` and no attack is sent. Optional boxed ids such as `Integer id`
are left null in auto-created payloads so the server assigns a new record instead of
overwriting an existing row.

To create a record through a `POST` endpoint, ownercheck first inspects the request DTO and
builds a small JSON body without running application code. It reads fields, getters, and
constructor parameters (including `@JsonCreator` and single-public-constructor shapes),
honors `@JsonProperty` and standard class-level `@JsonNaming` strategies, and applies common
bean-validation constraints such as `@NotNull`, `@Size`, `@Min`/`@Max`, and `@Email`.
Required discriminator fields such as `type` or `status` are given a valid non-null value
instead of being left blank. If constraints cannot be satisfied (for example an
unsatisfiable `@Size`, an unsupported naming strategy, or a required collection whose
element type is unknown), no `POST` is sent and the endpoint is `UNVERIFIED` with the exact
reason.

Creating `POST` endpoints sometimes require query parameters (for example
`POST /api/orders?tenantId=acme`). Ownercheck discovers each named `@RequestParam` with its
requiredness and type. Values come from explicit `.seedQuery(...)` or
`@OwnerSeed(query = {"tenantId=acme"})` configuration first, then from a same-named creator
path-variable or parent binding for nested routes, and finally (Tier 2 only) from safe type
defaults such as `ownercheck`, `1`, `true`, an enum's first constant, or current UUID/date
values. Optional query parameters are left out unless configured or bound. A Tier 1 seed
that is still missing a required query parameter is not sent and becomes `UNVERIFIED` with
the missing names; an unsupported required Tier 2 type also fails clearly. Values sent on
the creating `POST` are reused for same-named query parameters on the target route.

Nested creators can also need a generated parent id inside a Tier 1 JSON body. Before a
Tier 1 recipe payload is serialized, ownercheck walks its string values (including nested
objects, arrays, lists, and maps) and replaces `{bindingName}` tokens with the generated
creator/parent bindings, for example `{"orderId": "{orderId}"}`. Substitution happens before
canary detection, so `"CANARY-ITEM-{orderId}"` registers the exact expanded value that was
sent. Unknown tokens stay literal, and the walk has a fixed depth cap. Direct
`SeededResource` values, Tier 2 synthesized payloads, and `.seedQuery(...)` values are not
rewritten; an explicit `.seed(..., Set<String>)` canary set is also used as-is.

### Keeping test state under control

Each target endpoint gets a fresh User A seed, so attacking one endpoint cannot delete the
record another endpoint needs. That is isolation between checks, not a rollback: attack
requests really change the test application. To clean up created rows, files, or other
external state, register `.afterAudit(report -> cleanup())`. The callback runs once after
the JSON, HTML, and SARIF reports are written and before failure gates throw, so it still runs when
the audit fails with an `OwnerCheckFailureException`. Multiple callbacks run in registration
order. If cleanup fails while another failure is already being thrown, the cleanup error is
attached as suppressed so the real audit failure is not hidden.

A test-level `@Transactional` annotation is another option, but only when it is safe:
synchronous MockMvc requests whose controller/service writes all join the test transaction
(for example, JPA repositories on the same transaction-bound `EntityManager`) will roll back
at test end. It is **not** safe if application code commits independently with
`REQUIRES_NEW`, `TransactionTemplate`, `@Async`/other threads, manual connections, or
non-transactional stores such as files, caches, in-memory maps, or remote calls. It can also
hide flush/commit-time errors that would happen in production, so explicit `.afterAudit(...)`
cleanup is the safer default when in doubt.

When capturing the id, ownercheck tries common response keys (`id`, `uuid`, `orderId`,
the target's last path-variable name, `data.id`) and then the `Location` header. For other
shapes, `.idPath(jsonPath)` sets a global JSON path (for example `data.item.id`),
`.idPath(pathTemplate, jsonPath)` overrides it for one target, and
`.idBindings(pathTemplate, Map.of(...))` maps several target path/query parameters to JSON
paths in the same creation response. Configured paths support dotted fields and array
indexes; if a configured path is missing, the endpoint is `UNVERIFIED` with the exact
path in the evidence.

## 7. What you add to a test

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
                .userA("alice", request -> request.header("Authorization", "Bearer " + aliceToken))
                .userB("bob", request -> request.header("Authorization", "Bearer " + bobToken))
                .includePaths("/api/**")
                .allowPublic("GET", "/api/products/{id}")
                .attackBody("PUT", "/api/orders/{id}",
                        () -> Map.of("note", "OC-ATTACK-CANARY-1"))
                .failOnVulnerabilities(true)
                .failOnUnverified(true);
    }
}
```

`attackBody(...)` supplies a JSON body for a `PUT`, `PATCH`, or `DELETE` target when
automatic synthesis cannot build one, or when you want a specific payload. Mark a string
in the payload with `CANARY` or an `OC-` prefix so ownercheck can prove the change.
Alternatively, annotate a no-argument helper method on the test class with `@OwnerAttack`
and the extension will register it automatically, just as it does for `@OwnerSeed`; for
non-extension setup call `.attackBodyFrom(object)` yourself. `@OwnerSeed` and `@OwnerAttack`
helpers are both called lazily and explicit `.attackBody(...)` configuration wins over an
annotation for the same method and path.

User A owns the records. User B tries to reach those records. ownercheck writes:

- `target/ownercheck/ownercheck-report.json`
- `target/ownercheck/ownercheck-report.html`
- `target/ownercheck/ownercheck-report.sarif`

`@OwnerCheckTest` uses `target/ownercheck/<TestClassName>` unless the test sets
`.reportTo(...)`.

## 8. What the sample apps show

```mermaid
flowchart LR
    V[vulnerable-shop] -->|9 proven leaks| VR[VULNERABLE]
    S[secure-shop] -->|owner checks return 404| SR[SAFE]
    P[GET /api/products/id] -->|intentionally public| PR[PUBLIC_ALLOWED]
```

| Sample | Expected result |
| --- | --- |
| `vulnerable-shop` | 10 endpoints: 9 `VULNERABLE`, 1 `PUBLIC_ALLOWED`. Catches collection, read, update, patch, delete, POST-with-id, and nested item leaks |
| `secure-shop` | 10 endpoints: 0 `VULNERABLE`, 9 `SAFE`, 1 `PUBLIC_ALLOWED` |

## 9. What ownercheck does not claim

ownercheck currently looks for **horizontal** bugs: User B reaching User A's
records. It does not yet prove every security property of an API.

Read [`limitations.md`](limitations.md) for the exact boundaries, and
[`roadmap.md`](roadmap.md) for the work still planned.

The short version:

- It needs two real test users.
- It can only prove a leak when the canary or a state change is visible.
- Unverified endpoints are coverage holes, not passes.
- Sample apps use demo tokens such as `alice-token`. Those samples are teaching
  apps, not production login systems.

## 10. Where to go next

1. Run `mvn clean test` from the repository root.
2. Open `samples/vulnerable-shop/target/ownercheck/ownercheck-report.html`.
3. Open `samples/secure-shop/target/ownercheck/ownercheck-report.html`.
4. Read [`code-check.md`](code-check.md) for the library security and readability review.
