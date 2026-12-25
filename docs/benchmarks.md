# Phase 2 benchmarks

These numbers come from real runs on 25 Dec 2026. Unverified endpoints are listed,
not hidden. Catch / miss rates are reported only where a run actually completed.

## Status

Three open-source repositories were cloned at pinned commits. Two produced measured
ownercheck audits. The third could not run because ownercheck targets Spring Boot 3 /
Jakarta / Spring Framework 6 MockMvc.

| Repository | Commit | Why it was chosen | Result |
| --- | --- | --- | --- |
| [spring-petclinic/spring-petclinic-rest](https://github.com/spring-petclinic/spring-petclinic-rest) | `226abcdc12baa65f2f1cf4f49f2733d4319b7324` | Public Spring Boot REST sample | Measured: 25 endpoints, 4 vulnerable, 0 safe, 0 public, 21 unverified |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | `3be767b4d6ebde5e331302c546d31a3e6884737c` | Canonical Boot app; HTML MVC rather than JSON REST | Measured: 14 endpoints, 0 verified, 14 unverified |
| [gothinkster/spring-boot-realworld-example-app](https://github.com/gothinkster/spring-boot-realworld-example-app) | `ee17e31aafe733d98c4853c8b9a74d7f2f6c924a` | RealWorld API with users and articles | Audit did not complete; see setup failure below |

## Local sample measurements

These numbers were measured from this repository's sample audits. They are teaching
apps, not Phase 2 substitutes.

| App | Endpoints | Vulnerable | Safe | Public | Unverified |
| --- | --- | --- | --- | --- | --- |
| `samples/vulnerable-shop` | 10 | 9 | 0 | 1 | 0 |
| `samples/secure-shop` | 10 | 0 | 9 | 1 | 0 |

The extra endpoints versus the original Phase 1 shops are the collection list, PATCH,
POST cancel, and nested item PATCH/DELETE.

## spring-petclinic-rest

Setup:

- Spring Boot 4.2.0, Java 17.
- Smallest audit: manual MockMvc with `springSecurity()`,
  `@Qualifier("requestMappingHandlerMapping")`, users `admin` (`OWNER_ADMIN` +
  `VET_ADMIN`) versus `owner` (`OWNER_ADMIN`), `includePaths("/api/**")`,
  `failOnVulnerabilities(false)`.
- Auto-seed only. No explicit `.seed(...)` recipes.

Measured auto-only summary:

```text
OWNERCHECK_SUMMARY total=25 verified=4 vulnerable=4 safe=0 public=0 unverified=21
```

Verified findings, all `VULNERABLE`:

| Endpoint | Evidence |
| --- | --- |
| `GET /api/visits` | User B list contained User A's visit canary |
| `GET /api/visits/{visitId}` | `GET /api/visits/6` as owner returned User A's canary |
| `PUT /api/visits/{visitId}` | User A's follow-up GET contained the attacker canary after HTTP 204 |
| `DELETE /api/visits/{visitId}` | User A's follow-up GET returned 404 after User B's DELETE |

This app is role-based clinic admin access (`OWNER_ADMIN` / `VET_ADMIN`), not
per-user ownership. The visit findings show that one `OWNER_ADMIN` can read and
change another `OWNER_ADMIN`'s visit records. That matches the library contract
(User B reached User A's canary or changed User A's record). It is not a claim
that petclinic-rest intended per-owner isolation.

Unverified causes, 21 endpoints:

- `POST /api/owners`, `/api/pettypes`, `/api/specialties`, and `/api/vets` returned
  HTTP 400 `MethodArgumentNotValidException`. Auto-synthesis does not honor
  `@Pattern` name rules, so those creates never produced a seed.
- Nested owner/pet routes stayed unverified because the parent owner could not
  be created.
- `GET/PUT/DELETE /api/pets...` and `GET /api/pets`: no `POST /api/pets` creator
  exists. Pets are created under `/api/owners/{ownerId}/pets`.

An earlier auto-only run, before optional Integer ids were left null, reported
`GET /api/visits` and `GET /api/visits/{visitId}` as `SAFE` while PUT/DELETE were
`VULNERABLE`. Auto-seed had sent `"id": 1`, petclinic-rest stored that as visit 1,
and later seeds overwrote the same fixture row. GET attacks then looked for a
canary that a later seed had already replaced. After the payload fix, visit
attacks used newly assigned ids 6, 7, and 8, and the GET leaks were caught.

## spring-petclinic

Setup:

- Spring Boot 4.2.0, HTML form MVC, no JSON `@RequestBody` APIs.
- Dummy no-op User A / User B identities, because the app has no login.
- `@Qualifier("requestMappingHandlerMapping")` was required; Boot 4 exposes more
  than one mapping bean.

Measured summary:

```text
OWNERCHECK_SUMMARY total=14 verified=0 vulnerable=0 safe=0 public=0 unverified=14
```

Every discovered endpoint was `UNVERIFIED`. Typical reasons:

- Collection pages such as `GET /`, `/oups`, `/owners/find`, `/vets`: no matching
  POST creator.
- `GET /owners/new`: `POST /owners/new` has no `@RequestBody` to synthesize
  (form POST).
- `GET /owners/{ownerId}`: no `POST /owners`.
- Form edit/new routes such as `/owners/{ownerId}/edit` and nested pet/visit
  forms: creating path placeholders did not match the seeder's parent-count rule.

No catch / miss claim is made for this app. It is outside ownercheck's JSON REST
seed path, and the unverified count is the honest result.

## spring-boot-realworld-example-app

Setup attempted:

- Commit above, Spring Boot 2.6.3, Java 11 source, Gradle 7.4.
- `mavenLocal()` plus `ownercheck-spring` 0.1.0-SNAPSHOT.
- Gradle 7.4 failed on Java 25 (`Unsupported class file major version 69`).
- Retried with JDK 17. The app context started, then the audit failed with:

```text
java.lang.NoClassDefFoundError: org/springframework/test/web/servlet/request/AbstractMockHttpServletRequestBuilder
```

ownercheck-spring is compiled against Spring Framework 6 MockMvc and Jakarta.
This Boot 2 / `javax` app is unsupported. No endpoint counts are claimed.

## How to rerun Phase 2

1. Clone one repository at the pinned commit.
2. `mvn install` ownercheck locally; Maven Central is not published.
3. Add a smallest-possible audit with two real users.
4. Record discovered, verified, vulnerable, safe, public, and unverified counts.
5. List every unverified reason. Do not hide coverage gaps.
