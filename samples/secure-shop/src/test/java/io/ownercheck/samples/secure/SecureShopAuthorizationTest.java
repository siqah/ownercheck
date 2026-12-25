package io.ownercheck.samples.secure;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.report.DefaultReportWriter;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.junit.OwnerCheckConfigurer;
import io.ownercheck.spring.junit.OwnerCheckTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@OwnerCheckTest
class SecureShopAuthorizationTest implements OwnerCheckConfigurer {

    private static final Path REPORT_DIR = Path.of("target", "ownercheck");
    private static final List<String> OWNER_CHECKED_ENDPOINTS = List.of(
            "GET /api/orders/{id}",
            "PUT /api/orders/{id}",
            "PATCH /api/orders/{id}",
            "POST /api/orders/{id}",
            "DELETE /api/orders/{id}",
            "GET /api/orders/{orderId}/items/{itemId}",
            "PATCH /api/orders/{orderId}/items/{itemId}",
            "DELETE /api/orders/{orderId}/items/{itemId}");

    @Autowired
    private MockMvc mockMvc;

    @Override
    public OwnerCheck.Builder configureOwnerCheck() {
        // Deliberately uses the mockMvc-only overload to exercise handler-mapping lookup
        // through the dispatcher's WebApplicationContext.
        return OwnerCheck.with(mockMvc)
                .appName("secure-shop")
                .userA("alice", request -> request.header("Authorization", "Bearer " + AuthSupport.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + AuthSupport.BOB_TOKEN))
                .includePaths("/api/**")
                .excludePaths("/api/health", "/api/auth/**")
                .allowPublic("GET", "/api/products/{id}")
                .reportTo(REPORT_DIR)
                .failOnVulnerabilities(true);
    }

    @Test
    void reportsZeroVulnerabilitiesAndNoFalsePositives(AuditReport report) {
        assertEquals(10, report.totalEndpoints());
        assertEquals(0, report.vulnerableCount());
        assertEquals(9, report.safeCount());
        assertEquals(1, report.publicAllowedCount());
        assertEquals(0, report.unverifiedCount());
        assertEquals(9, report.verifiedCount());
        assertFalse(report.hasVulnerabilities());

        Map<String, Finding> findings = report.findings().stream()
                .collect(Collectors.toMap(
                        finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                        Function.identity()));

        for (String key : OWNER_CHECKED_ENDPOINTS) {
            Finding finding = findings.get(key);
            assertEquals(FindingStatus.SAFE, finding.status(), key + " " + finding.evidence());
            assertTrue(finding.requestSummary().endsWith(" as bob"), finding.requestSummary());
        }

        Finding list = findings.get("GET /api/orders");
        assertEquals(FindingStatus.SAFE, list.status(), list.evidence());
        assertEquals(200, list.responseStatus());
        assertTrue(list.evidence().contains("no owner canary"), list.evidence());

        Finding product = findings.get("GET /api/products/{id}");
        assertEquals(FindingStatus.PUBLIC_ALLOWED, product.status());
        assertEquals(0, product.responseStatus());
        assertTrue(product.evidence().contains("Explicitly allowlisted as public in OwnerCheck configuration"), product.evidence());
        assertTrue(product.evidence().contains("GET /api/products/{id}"), product.evidence());
    }

    @Test
    void writesCleanReportsWithExplicitCoverage(AuditReport report) throws IOException {
        Path jsonPath = REPORT_DIR.resolve(DefaultReportWriter.JSON_FILE_NAME);
        Path htmlPath = REPORT_DIR.resolve(DefaultReportWriter.HTML_FILE_NAME);
        assertTrue(Files.exists(jsonPath));
        assertTrue(Files.exists(htmlPath));

        JsonNode json = new ObjectMapper().readTree(Files.readString(jsonPath));
        assertEquals("secure-shop", json.path("appName").asText());
        assertEquals(10, json.path("summary").path("totalEndpoints").asInt());
        assertEquals(9, json.path("summary").path("verifiedEndpoints").asInt());
        assertEquals(0, json.path("summary").path("vulnerable").asInt());
        assertEquals(9, json.path("summary").path("safe").asInt());
        assertEquals(1, json.path("summary").path("publicAllowed").asInt());
        assertEquals(0, json.path("summary").path("unverified").asInt());
        assertEquals(10, json.path("findings").size());

        String html = Files.readString(htmlPath);
        assertTrue(html.contains("secure-shop"));
        assertTrue(html.contains("No confirmed cross-user vulnerabilities"));
        assertTrue(html.contains("Verified: 9 of 10 endpoints"));
        assertFalse(html.contains("Coverage warning."));
        assertFalse(html.contains("class=\"badge badge-vulnerable\""));
        assertEquals(0, report.vulnerableCount());
    }

    @Test
    void publicCatalogRemainsReadableWithoutAuthentication() throws Exception {
        mockMvc.perform(get("/api/products/1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Demo Widget"));
    }
}
