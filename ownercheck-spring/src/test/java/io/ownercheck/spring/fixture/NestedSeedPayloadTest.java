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
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class NestedSeedPayloadTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void tierOnePayloadSubstitutesGeneratedParentIdBeforeCanaryDetection() {
        AuditReport report = OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-nested-seed")
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths("/api/nested-seed/**")
                .seed("POST", "/api/nested-seed/{parentId}/children",
                        () -> Map.of("parentId", "{parentId}", "label", "CANARY-NESTED-{parentId}"))
                .reportTo(reportDir)
                .failOnVulnerabilities(false)
                .run();

        Finding parent = finding(report, "GET /api/nested-seed/{id}");
        Finding child = finding(report, "GET /api/nested-seed/{parentId}/children/{childId}");
        assertEquals(FindingStatus.VULNERABLE, parent.status(), parent.evidence());
        assertEquals(FindingStatus.VULNERABLE, child.status(), child.evidence());
        assertTrue(child.evidence().contains("CANARY-NESTED-"), child.evidence());
        assertFalse(child.evidence().contains("{parentId}"), child.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    private static Finding finding(AuditReport report, String key) {
        return report.findings().stream()
                .collect(Collectors.toMap(
                        finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                        Function.identity()))
                .get(key);
    }
}
