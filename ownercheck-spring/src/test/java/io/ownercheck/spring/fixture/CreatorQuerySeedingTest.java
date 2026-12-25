package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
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
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class CreatorQuerySeedingTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void tierTwoSynthesizesRequiredCreatorQueryDefaultsAndOmitsOptionalParams() {
        AuditReport report = builder("/api/queries/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/queries/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertTrue(get.evidence().contains("Owner canary 'OC-CANARY-"), get.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void tierOneUsesConfiguredSeedQueryForCreator() {
        AuditReport report = builder("/api/query-config/**")
                .seed("POST", "/api/query-config", () -> Map.of("label", "CANARY-QUERY-TIER1"))
                .seedQuery("POST", "/api/query-config", Map.of("tenantId", "acme"))
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/query-config/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertTrue(get.evidence().contains("CANARY-QUERY-TIER1"), get.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void seedQueryAppliesToTierTwoAutoCreationIncludingOptionalParams() {
        AuditReport report = builder("/api/query-config/**")
                .seedQuery("POST", "/api/query-config", Map.of("tenantId", "acme", "tag", "vip"))
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/query-config/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertTrue(get.evidence().contains("Owner canary 'OC-CANARY-"), get.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void tierOneFailsWithMissingRequiredQueryParameterWhenNoneConfigured() {
        AuditReport report = builder("/api/query-config/**")
                .seed("POST", "/api/query-config", () -> Map.of("label", "CANARY-QUERY-MISSING"))
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/query-config/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertTrue(get.evidence().contains(
                "POST /api/query-config is missing required creator query parameter(s) [tenantId]"),
                get.evidence());
        assertTrue(get.evidence().contains("Tier 2 auto-create"), get.evidence());
        assertTrue(get.evidence().contains(
                "POST /api/query-config?tenantId=ownercheck returned HTTP 400"), get.evidence());
    }

    @Test
    void ownerSeedAnnotationSuppliesCreatorQueryParameters() {
        AuditReport report = builder("/api/query-annotated/**")
                .seedFrom(this)
                .failOnVulnerabilities(false)
                .run();

        Finding get = finding(report, "GET /api/query-annotated/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertTrue(get.evidence().contains("CANARY-QUERY-ANNOTATED"), get.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void tierTwoReusesParentPathVariableBindingForCreatorQuery() {
        AuditReport report = builder("/api/query-parents/**").failOnVulnerabilities(false).run();

        Finding parent = finding(report, "GET /api/query-parents/{id}");
        Finding child = finding(report, "GET /api/query-parents/{parentId}/children/{id}");
        assertEquals(FindingStatus.VULNERABLE, parent.status(), parent.evidence());
        assertEquals(FindingStatus.VULNERABLE, child.status(), child.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void tierTwoPropagatesCreatorQueryValueToTargetQueryBinding() {
        AuditReport report = builder("/api/query-scoped/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/query-scoped/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void tierTwoFailsClearlyForUnsupportedRequiredCreatorQueryType() {
        AuditReport report = builder("/api/query-unsupported/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/query-unsupported/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertTrue(get.evidence().contains(
                "Cannot synthesize required creator query parameter 'filter' of type List"
                        + " for POST /api/query-unsupported"),
                get.evidence());
    }

    @OwnerSeed(endpoint = "/api/query-annotated", query = {"tenantId=acme"})
    Object annotatedQuerySeed() {
        return Map.of("label", "CANARY-QUERY-ANNOTATED");
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-creator-queries")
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
}
