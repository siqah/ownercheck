package io.ownercheck.core.report;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SarifAndMergeTest {

    @Test
    void writesEscapedSarifForVulnerableAndUnverifiedFindings(@TempDir Path tempDir) throws Exception {
        EndpointSpec endpoint = new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
        AuditReport report = AuditReport.of("shop <x>", Instant.parse("2026-01-02T03:04:05Z"), List.of(
                new Finding(FindingStatus.VULNERABLE, endpoint, "GET /api/orders/1 as bob", 200,
                        "Owner canary 'CANARY-1' leaked <script>"),
                new Finding(FindingStatus.SAFE, endpoint, "GET /api/orders/1 as bob", 404, "blocked")));

        new DefaultReportWriter().write(report, tempDir);

        String sarif = Files.readString(tempDir.resolve(SarifReportWriter.SARIF_FILE_NAME));
        assertTrue(sarif.contains("\"version\": \"2.1.0\""));
        assertTrue(sarif.contains("https://github.com/siqah/ownercheck"));
        assertTrue(sarif.contains("\"level\": \"error\""));
        assertTrue(sarif.contains("CANARY-1"));
        assertTrue(sarif.contains("shop <x>") || sarif.contains("shop \\u003cx\\u003e"));
        assertTrue(Files.exists(tempDir.resolve(DefaultReportWriter.JSON_FILE_NAME)));
    }

    @Test
    void mergePrefersIncomingFindingsForTheSameEndpoint() {
        EndpointSpec get = new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
        EndpointSpec delete = new EndpointSpec(HttpMethod.DELETE, "/api/orders/{id}");
        AuditReport first = AuditReport.of("shop", List.of(
                new Finding(FindingStatus.SAFE, get, "GET a", 404, "blocked")));
        AuditReport second = AuditReport.of("shop", List.of(
                new Finding(FindingStatus.VULNERABLE, get, "GET b", 200, "leak"),
                new Finding(FindingStatus.SAFE, delete, "DELETE b", 404, "blocked")));

        AuditReport merged = ReportMerger.merge(first, second);

        assertEquals(2, merged.totalEndpoints());
        assertEquals(1, merged.vulnerableCount());
        assertEquals(1, merged.safeCount());
    }
}
