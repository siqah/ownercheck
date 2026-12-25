package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.junit.OwnerCheckConfigurer;
import io.ownercheck.spring.junit.OwnerCheckTest;
import io.ownercheck.spring.junit.OwnerSeed;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
@OwnerCheckTest
class TierOneAuditTest implements OwnerCheckConfigurer {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @Override
    public OwnerCheck.Builder configureOwnerCheck() {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-tier-one")
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths(
                        "/api/explicit/**",
                        "/api/annotated/**",
                        "/api/direct/**",
                        "/api/unseeded/**",
                        "/api/public/**")
                .seed("POST", "/api/explicit", () -> Map.of("label", "CANARY-EXPLICIT-OK-123"))
                .reportTo(java.nio.file.Path.of("target", "ownercheck-fixture-tier-one"))
                .failOnVulnerabilities(false);
    }

    @OwnerSeed(endpoint = "/api/annotated", method = "POST")
    Object annotatedSeed() {
        return Map.of("label", "CANARY-ANNOTATED-OK-456");
    }

    @OwnerSeed(endpoint = "/api/direct/{id}", method = "GET")
    SeededResource directSeed() {
        EndpointSpec target = new EndpointSpec(HttpMethod.GET, "/api/direct/{id}");
        return new SeededResource(target, "alice", "900", Set.of("CANARY-DIRECT-SEED-900"));
    }

    @Test
    void usesTierOneSeedsReportsPublicAndNeverFabricatesAnUnseededResult(AuditReport report) {
        assertEquals(5, report.totalEndpoints());
        assertEquals(3, report.vulnerableCount());
        assertEquals(0, report.safeCount());
        assertEquals(1, report.publicAllowedCount());
        assertEquals(1, report.unverifiedCount());
        assertEquals(3, report.verifiedCount());

        Map<String, Finding> findings = byKey(report);

        Finding explicit = findings.get("GET /api/explicit/{id}");
        assertEquals(FindingStatus.VULNERABLE, explicit.status());
        assertEquals(200, explicit.responseStatus());
        assertTrue(explicit.evidence().contains("CANARY-EXPLICIT-OK-123"), explicit.evidence());

        Finding annotated = findings.get("GET /api/annotated/{id}");
        assertEquals(FindingStatus.VULNERABLE, annotated.status());
        assertEquals(200, annotated.responseStatus());
        assertTrue(annotated.evidence().contains("CANARY-ANNOTATED-OK-456"), annotated.evidence());

        Finding direct = findings.get("GET /api/direct/{id}");
        assertEquals(FindingStatus.VULNERABLE, direct.status());
        assertEquals(200, direct.responseStatus());
        assertTrue(direct.requestSummary().equals("GET /api/direct/900 as bob"), direct.requestSummary());
        assertTrue(direct.evidence().contains("CANARY-DIRECT-SEED-900"), direct.evidence());

        Finding unseeded = findings.get("GET /api/unseeded/{id}");
        assertEquals(FindingStatus.UNVERIFIED, unseeded.status());
        assertEquals(0, unseeded.responseStatus());
        assertEquals("GET /api/unseeded/{id}", unseeded.requestSummary());
        assertTrue(unseeded.evidence().contains("No seed data for GET /api/unseeded/{id}"), unseeded.evidence());
        assertTrue(unseeded.evidence().contains("no POST endpoint found at /api/unseeded"), unseeded.evidence());

        Finding publicRoute = findings.get("GET /api/public/{id}");
        assertEquals(FindingStatus.PUBLIC_ALLOWED, publicRoute.status());
        assertEquals(0, publicRoute.responseStatus());
        assertEquals("@PublicEndpoint: Fixture public catalog", publicRoute.evidence());

        String html = new io.ownercheck.core.report.DefaultReportWriter().toHtml(report);
        assertTrue(html.contains("Coverage warning."));
        assertTrue(html.contains("Verified: 3 of 5 endpoints"));
    }

    private static Map<String, Finding> byKey(AuditReport report) {
        return report.findings().stream().collect(Collectors.toMap(
                finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                Function.identity()));
    }
}
