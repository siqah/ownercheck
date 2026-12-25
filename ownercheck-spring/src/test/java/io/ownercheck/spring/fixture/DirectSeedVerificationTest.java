package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.junit.OwnerSeed;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.nio.file.Path;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class DirectSeedVerificationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void directSeedIsVerifiedAsUserABeforeTheAttack() {
        AuditReport report = builder("/api/direct/**")
                .seedFrom(new ValidDirectGetSeed())
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/direct/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(200, get.responseStatus());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void directSeedWithMissingRecordBecomesUnverified() {
        AuditReport report = builder("/api/direct/**")
                .seedFrom(new MissingRecordDirectGetSeed())
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/direct/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("failed verification as User A"), get.evidence());
        assertTrue(get.evidence().contains("GET /api/direct/999"), get.evidence());
        assertTrue(get.evidence().contains("with an empty body"), get.evidence());
    }

    @Test
    void directSeedWithWrongCanaryBecomesUnverified() {
        AuditReport report = builder("/api/direct/**")
                .seedFrom(new WrongCanaryDirectGetSeed())
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/direct/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("failed verification as User A"), get.evidence());
        assertTrue(get.evidence().contains("GET /api/direct/900"), get.evidence());
        assertTrue(get.evidence().contains("did not contain any of the seed canaries"), get.evidence());
        assertTrue(get.evidence().contains("CANARY-DIRECT-WRONG-900"), get.evidence());
    }

    @Test
    void directSeedReadReturningNon2xxBecomesUnverified() {
        AuditReport report = builder("/api/direct-missing/**")
                .seedFrom(new MissingRecord404DirectGetSeed())
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/direct-missing/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("failed verification as User A"), get.evidence());
        assertTrue(get.evidence().contains("GET /api/direct-missing/1"), get.evidence());
        assertTrue(get.evidence().contains("returned HTTP 404 instead of a 2xx response"), get.evidence());
    }

    @Test
    void directSeedForMutationIsVerifiedThroughTheSiblingGet() {
        AuditReport report = builder("/api/renamable/**")
                .seedFrom(new ValidDirectPutSeed())
                .failOnVulnerabilities(false)
                .run();

        Finding put = finding(report, "PUT /api/renamable/{id}");
        assertEquals(FindingStatus.VULNERABLE, put.status(), put.evidence());
        assertEquals(200, put.responseStatus());
        assertTrue(put.evidence().contains("attacker canary"), put.evidence());
        assertEquals(FindingStatus.SAFE, finding(report, "GET /api/renamable/{id}").status());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void directSeedForMutationWithoutSiblingGetBecomesUnverified() {
        AuditReport report = builder("/api/direct-no-get/**")
                .seedFrom(new NoSiblingGetDirectPutSeed())
                .failOnVulnerabilities(false)
                .run();

        Finding put = finding(report, "PUT /api/direct-no-get/{id}");
        assertEquals(FindingStatus.UNVERIFIED, put.status());
        assertEquals(0, put.responseStatus());
        assertTrue(put.evidence().contains("failed verification as User A"), put.evidence());
        assertTrue(put.evidence().contains("no GET endpoint exists at /api/direct-no-get/{id}"), put.evidence());
    }

    @Test
    void directSeedVerificationIdentityFailureBecomesUnverified() {
        AuditReport report = builder("/api/direct/**")
                .seedFrom(new ValidDirectGetSeed())
                .userA("alice", request -> {
                    throw new IllegalStateException("alice login broke");
                })
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/direct/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("failed verification as User A"), get.evidence());
        assertTrue(get.evidence().contains("User A identity provider failed: alice login broke"), get.evidence());
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-direct-verification")
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths(includePaths)
                .reportTo(reportDir);
    }

    private static Finding finding(AuditReport report, String key) {
        return report.findings().stream()
                .collect(Collectors.toMap(
                        finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                        Function.identity()))
                .get(key);
    }

    static class ValidDirectGetSeed {
        @OwnerSeed(endpoint = "/api/direct/{id}", method = "GET")
        SeededResource seed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.GET, "/api/direct/{id}"),
                    "alice",
                    "900",
                    Set.of("CANARY-DIRECT-SEED-900"));
        }
    }

    static class MissingRecordDirectGetSeed {
        @OwnerSeed(endpoint = "/api/direct/{id}", method = "GET")
        SeededResource seed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.GET, "/api/direct/{id}"),
                    "alice",
                    "999",
                    Set.of("CANARY-DIRECT-MISSING-999"));
        }
    }

    static class WrongCanaryDirectGetSeed {
        @OwnerSeed(endpoint = "/api/direct/{id}", method = "GET")
        SeededResource seed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.GET, "/api/direct/{id}"),
                    "alice",
                    "900",
                    Set.of("CANARY-DIRECT-WRONG-900"));
        }
    }

    static class MissingRecord404DirectGetSeed {
        @OwnerSeed(endpoint = "/api/direct-missing/{id}", method = "GET")
        SeededResource seed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.GET, "/api/direct-missing/{id}"),
                    "alice",
                    "1",
                    Set.of("CANARY-DIRECT-404-1"));
        }
    }

    static class ValidDirectPutSeed {
        @OwnerSeed(endpoint = "/api/renamable/{id}", method = "PUT")
        SeededResource seed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.PUT, "/api/renamable/{id}"),
                    "alice",
                    "910",
                    Set.of("CANARY-DIRECT-MUTATION-910"));
        }
    }

    static class NoSiblingGetDirectPutSeed {
        @OwnerSeed(endpoint = "/api/direct-no-get/{id}", method = "PUT")
        SeededResource seed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.PUT, "/api/direct-no-get/{id}"),
                    "alice",
                    "1",
                    Set.of("CANARY-DIRECT-NO-GET-1"));
        }
    }
}
