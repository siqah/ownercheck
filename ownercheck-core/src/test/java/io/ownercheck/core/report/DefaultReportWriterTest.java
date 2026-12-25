package io.ownercheck.core.report;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultReportWriterTest {

    private final DefaultReportWriter writer = new DefaultReportWriter();

    @Test
    void writesJsonAndHtmlWithTopLevelVerifiedAndUnverifiedCounts(@TempDir Path tempDir) throws IOException {
        AuditReport report = sampleReport();

        writer.write(report, tempDir);

        Path jsonPath = tempDir.resolve(DefaultReportWriter.JSON_FILE_NAME);
        Path htmlPath = tempDir.resolve(DefaultReportWriter.HTML_FILE_NAME);
        assertTrue(Files.exists(jsonPath));
        assertTrue(Files.exists(htmlPath));

        String json = Files.readString(jsonPath);
        assertTrue(json.contains("\"schemaVersion\": \"1.0\""));
        assertTrue(json.contains("\"totalEndpoints\": 4"));
        assertTrue(json.contains("\"verifiedEndpoints\": 3"));
        assertTrue(json.contains("\"vulnerable\": 1"));
        assertTrue(json.contains("\"safe\": 2"));
        assertTrue(json.contains("\"publicAllowed\": 0"));
        assertTrue(json.contains("\"unverified\": 1"));
        assertTrue(json.contains("\"status\": \"VULNERABLE\""));
        assertTrue(json.contains("\"evidence\": \"Owner canary 'CANARY-1' leaked\""));
        assertTrue(json.contains("\"requestSummary\": \"DELETE /api/orders/7 as bob\""));

        String html = Files.readString(htmlPath);
        assertTrue(html.startsWith("<!DOCTYPE html>"));
        assertTrue(html.contains("Verified: 3 of 4 endpoints &middot; Unverified: 1"));
        assertTrue(html.contains("Coverage warning."));
        assertTrue(html.contains("VULNERABLE"));
        assertTrue(html.contains("UNVERIFIED"));
        assertTrue(html.contains("SAFE"));
        assertTrue(html.contains("DELETE /api/orders/7 as bob"));
        assertFalse(html.contains("<script"));
    }

    @Test
    void escapesHtmlAndJsonSpecialCharacters() {
        String nasty = "Owner <script>alert(\"x\")</script> & 'quoted' \\ line\nbreak";
        AuditReport report = AuditReport.of(
                "shop <alpha> & \"co\"",
                Instant.parse("2026-01-02T03:04:05Z"),
                List.of(new Finding(
                        FindingStatus.UNVERIFIED,
                        new EndpointSpec(HttpMethod.GET, "/api/orders/{id}"),
                        "GET /api/orders/{id} as bob",
                        0,
                        nasty)));

        String html = writer.toHtml(report);
        String json = writer.toJson(report);

        assertFalse(html.contains("<script>alert"));
        assertTrue(html.contains("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;quoted&#39;"));
        assertTrue(html.contains("shop &lt;alpha&gt; &amp; &quot;co&quot;"));
        assertTrue(json.contains("\\\"x\\\""));
        assertTrue(json.contains("\\nbreak"));
        assertTrue(json.contains("2026-01-02T03:04:05Z"));
    }

    @Test
    void pluralizesVulnerabilityCountCorrectly() {
        EndpointSpec endpoint = new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
        AuditReport two = AuditReport.of("shop", List.of(
                new Finding(FindingStatus.VULNERABLE, endpoint, "a", 200, "leak"),
                new Finding(FindingStatus.VULNERABLE, endpoint, "b", 200, "leak")));

        assertTrue(writer.toHtml(two).contains("2 confirmed vulnerabilities found"));
        assertEquals("No confirmed cross-user vulnerabilities", verdictOf(writer.toHtml(AuditReport.of("shop", List.of()))));
    }

    @Test
    void rejectsInconsistentCounts() {
        EndpointSpec endpoint = new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
        Finding safe = new Finding(FindingStatus.SAFE, endpoint, "summary", 403, "blocked");

        assertThrows(IllegalArgumentException.class, () -> new AuditReport(
                Instant.now(), "shop", 1, 1, 0, 0, 0, List.of(safe)));
        assertThrows(IllegalArgumentException.class, () -> new AuditReport(
                Instant.now(), "shop", 2, 0, 1, 0, 0, List.of(safe)));
        assertThrows(IllegalArgumentException.class, () -> AuditReport.of(" ", List.of(safe)));
    }

    @Test
    void emptyReportStillHighlightsZeroCounts() {
        AuditReport report = AuditReport.of("empty-shop", Instant.parse("2026-03-04T05:06:07Z"), List.of());

        assertTrue(writer.toJson(report).contains("\"totalEndpoints\": 0"));
        assertTrue(writer.toHtml(report).contains("Verified: 0 of 0 endpoints"));
        assertTrue(writer.toHtml(report).contains("No in-scope endpoints were discovered."));
    }

    private static String verdictOf(String html) {
        int marker = html.indexOf("class=\"verdict ");
        int start = html.indexOf("<strong>", marker) + "<strong>".length();
        int end = html.indexOf("</strong>", start);
        return html.substring(start, end);
    }

    private static AuditReport sampleReport() {
        EndpointSpec top = new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
        EndpointSpec delete = new EndpointSpec(HttpMethod.DELETE, "/api/orders/{id}");
        EndpointSpec publicProduct = new EndpointSpec(HttpMethod.GET, "/api/products/{id}");
        EndpointSpec nested = new EndpointSpec(HttpMethod.GET, "/api/orders/{orderId}/items/{itemId}");
        List<Finding> findings = List.of(
                new Finding(FindingStatus.VULNERABLE, top, "GET /api/orders/7 as bob", 200,
                        "Owner canary 'CANARY-1' leaked"),
                new Finding(FindingStatus.SAFE, delete, "DELETE /api/orders/7 as bob", 403, "User B was blocked with HTTP 403"),
                new Finding(FindingStatus.SAFE, nested, "GET /api/orders/1/items/2 as bob", 404, "User B was blocked with HTTP 404"),
                new Finding(FindingStatus.UNVERIFIED, publicProduct, "GET /api/products/{id}", 0,
                        "No seed available: POST /api/products is missing"));
        return AuditReport.of("demo <shop>", Instant.parse("2026-01-02T03:04:05Z"), findings);
    }
}
