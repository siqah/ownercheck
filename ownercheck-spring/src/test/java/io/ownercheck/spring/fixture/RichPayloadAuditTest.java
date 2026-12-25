package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.spring.OwnerCheck;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.nio.file.Path;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class RichPayloadAuditTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void autoSeedSynthesizesValidatedAndNamedDtoForTierTwoCreation() {
        AuditReport report = builder("/api/validated/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/validated/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(200, get.responseStatus());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void unsatisfiableDtoConstraintsBecomeUnverifiedWithExactReason() {
        AuditReport report = builder("/api/bad-constraints/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/bad-constraints/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("No seed data"), get.evidence());
        assertTrue(get.evidence().contains("Tier 2 auto-create failed"), get.evidence());
        assertTrue(get.evidence().contains("Unsatisfiable @Size constraints"), get.evidence());
        assertTrue(get.evidence().contains("name"), get.evidence());
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-rich-payloads")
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
