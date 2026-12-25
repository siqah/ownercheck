# ownercheck code check

This is a readability and security review of the library code. It is
separate from the BOLA bugs that ownercheck is designed to find in *other*
applications.

Review date: 25 Dec 2026. Scope: `ownercheck-annotations`, `ownercheck-core`,
`ownercheck-spring`, `ownercheck-testgen`, `github-action`, and the two sample apps.

## Verdict

The library code is suitable for a test dependency. Report output is escaped,
JSON parsing uses a tree reader, and there is no command execution or unsafe
Java deserialization.

The sample apps are teaching code. `vulnerable-shop` contains planted BOLA bugs
on purpose. Both samples use hard-coded demo tokens and must not be copied into
production login code.

## What was checked

| Area | Result |
| --- | --- |
| HTML report injection | Dynamic values are passed through `html()` escaping. A unit test proves `<script>` in evidence is escaped. |
| JSON report injection | Dynamic values are passed through `jsonString()` escaping. |
| SARIF report injection | SARIF messages use the same JSON encoder as the JSON report. |
| HTTP response parsing | Seed id extraction uses Jackson `readTree` plus validated dotted JSON paths (`JsonPaths`), not polymorphic deserialization or JSONPath expressions. |
| Seed trust | Direct seeds and created seeds are re-read as User A before the attack when a GET is available; a non-2xx, empty body, or absent canary makes the endpoint `UNVERIFIED`. |
| Reflection | `@OwnerSeed` and `@OwnerAttack` use `trySetAccessible()` only on the developer's own test helpers, and validate they are no-argument instance methods with accepted `POST` / mutation targets. Payload synthesis reads field/getter/constructor-parameter types and annotations by name; it does not execute application methods or constructors. Creator query metadata is read from the discovered handler's `@RequestParam` annotations and parameter types only. |
| Creator query parameters | `.seedQuery(...)` and `@OwnerSeed(query = ...)` values are validated (POST-only keys, non-blank names/values, no duplicate annotation names) and sent only as MockMvc request parameters on the creating `POST`. Query metadata never executes application code. |
| Canary strength | Shortened payload canaries keep at least 8 characters or synthesis fails; tiny substrings are never registered as leak evidence. Validation annotations are read reflectively, adding no runtime validation dependency. |
| Tier 1 payload placeholders | `{bindingName}` tokens are replaced only in string values by a single-pass regex over known generated bindings; no template evaluation or code execution is used. Recursive object/array substitution is capped at depth 32, unknown tokens stay literal, and substitution happens before canary detection so the registered canary matches the sent value. |
| After-audit cleanup | `.afterAudit(...)` callbacks are developer-supplied code invoked synchronously once per run after reports are written and before failure gates throw. They receive the completed report (or `null` on an early unexpected failure); cleanup exceptions are suppressed on an existing audit/gate failure, and callback-run lists are iterated as a snapshot. |
| File writes | Reports are written only to the configured output directory. |
| Secrets | The library does not store production credentials. Sample tokens are local demo values. |
| Core isolation | `ownercheck-core` has no Spring imports. |

## Findings

### Library: no critical vulnerability found

No issue was found that lets a report, seed payload, or HTTP response execute
code or inject script into the HTML report.

### Library: canary scan needed a depth limit

`Canaries.detectIn` walked nested JSON with no depth cap. A deeply nested seed
payload could overflow the stack during a test run. The scanner now stops at a
fixed depth. This is a test-time robustness fix.

### Library: detection gaps, not exploits

These can hide a real bug in the *application under test*. They are already
listed in [`limitations.md`](limitations.md):

- A GET that returns User A data without the canary field is reported `SAFE` unless
  the body matches User A's private representation.
- `PUBLIC_ALLOWED` routes are not requested unless `.probePublic(true)` is set.
- Optional boxed ids are left null; required numeric ids can still be synthesized.
- A direct `SeededResource` still needs a discoverable `GET` that returns one of the seed
  canaries as User A; otherwise the endpoint is `UNVERIFIED` rather than attacked.
- `failOnVulnerabilities` does not fail on `UNVERIFIED`; `.failOnUnverified(true)` closes
  that gap when the project opts in (default remains `false`).
- A mutation whose automatic payload synthesis fails is `UNVERIFIED` unless the project
  supplies an explicit body with `.attackBody(...)` or `@OwnerAttack`; an explicit body
  supplier that fails does not silently fall back to synthesis.
- Tier 2 synthesis cannot know restricted discriminator values or unsupported validation
  rules; if the generated payload is rejected or cannot be built, the endpoint is
  `UNVERIFIED` and should use Tier 1 or an explicit attack body.
- Tier 2 creator query defaults are fixed safe values, not domain guesses; if they are
  rejected or the required parameter type is unsupported, the endpoint is `UNVERIFIED` and
  should configure values with `.seedQuery(...)` or `@OwnerSeed(query = ...)`.
- Tier 1 `{bindingName}` placeholders only rewrite string values using generated
  parent/creator bindings; unknown tokens stay literal, and explicit canary sets are not
  rewritten. Recipes that need values from creator query parameters or other runtime data
  must build them themselves and mark the actual canary string.
- Cleanup callbacks are responsible for their own correctness; ownercheck only guarantees
  ordering around report writing and failure gates. Test-level `@Transactional` rollback is
  documented as unsafe for independently committing writes, async work, external stores, and
  when it would hide commit/flush-time failures.

### Samples: intentional and demo-only issues

| Location | Issue | Notes |
| --- | --- | --- |
| `samples/vulnerable-shop` | Missing owner checks on order GET/PUT/DELETE and nested item GET | Planted so ownercheck can prove detection |
| Both samples | Hard-coded bearer tokens `alice-token` and `bob-token` | Documented as sample authentication, not production security |
| Both samples | In-memory store, no TLS, no real identity provider | Fine for local tests |

`secure-shop` does check ownership and returns `404` for another user's record.

## Readability notes

The code is split into small types with clear names: discovery, seeding, attack,
verify, report. The longest classes are the seeder, the MockMvc executor, and
the report writer. They are still linear and commented at the behavior level.

Keep future changes in that style:

- one job per class
- proof before `VULNERABLE`
- exact `UNVERIFIED` reasons
- escaped report output
- no Spring types in `ownercheck-core`

## Follow-up

Roadmap work should keep this bar. See [`roadmap.md`](roadmap.md) and
[`how-it-works.md`](how-it-works.md).
