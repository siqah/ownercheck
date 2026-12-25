package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.junit.OwnerCheckConfigurer;
import io.ownercheck.spring.junit.OwnerCheckTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.Path;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
@OwnerCheckTest
class AutoSeedingAuditTest implements OwnerCheckConfigurer {

    @Autowired
    private MockMvc mockMvc;

    @Override
    public OwnerCheck.Builder configureOwnerCheck() {
        // mockMvc-only overload, no injected handler mapping.
        return OwnerCheck.with(mockMvc)
                .appName("fixture-auto")
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths("/api/secrets/**", "/api/location/**", "/api/notes")
                .ownerParam("noteId")
                .reportTo(Path.of("target", "ownercheck-fixture-auto"))
                .failOnVulnerabilities(false);
    }

    @Test
    void autoCreatesRecordsFromJsonIdsLocationHeadersAndOwnerQueryParams(AuditReport report) {
        assertEquals(3, report.totalEndpoints());
        assertEquals(3, report.vulnerableCount());
        assertEquals(0, report.safeCount());
        assertEquals(0, report.publicAllowedCount());
        assertEquals(0, report.unverifiedCount());

        Map<String, Finding> findings = report.findings().stream().collect(Collectors.toMap(
                finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                Function.identity()));

        Finding secret = findings.get("GET /api/secrets/{id}");
        assertEquals(FindingStatus.VULNERABLE, secret.status());
        assertEquals(200, secret.responseStatus());
        assertTrue(secret.evidence().contains("Owner canary 'OC-CANARY-"), secret.evidence());

        Finding location = findings.get("GET /api/location/{id}");
        assertEquals(FindingStatus.VULNERABLE, location.status());
        assertEquals(200, location.responseStatus());
        assertTrue(location.requestSummary().startsWith("GET /api/location/"), location.requestSummary());
        assertTrue(location.evidence().contains("Owner canary 'OC-CANARY-"), location.evidence());

        Finding note = findings.get("GET /api/notes");
        assertEquals(FindingStatus.VULNERABLE, note.status());
        assertEquals(200, note.responseStatus());
        assertTrue(note.requestSummary().startsWith("GET /api/notes?noteId="), note.requestSummary());
        assertTrue(note.requestSummary().endsWith(" as bob"), note.requestSummary());
        assertTrue(note.evidence().contains("Owner canary 'OC-CANARY-"), note.evidence());
    }
}
