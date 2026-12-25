package io.ownercheck.samples.vulnerable;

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
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
@AutoConfigureMockMvc
@OwnerCheckTest
class VulnerableShopAuthorizationTest implements OwnerCheckConfigurer {

    private static final Path REPORT_DIR = Path.of("target", "ownercheck");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @Override
    public OwnerCheck.Builder configureOwnerCheck() {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("vulnerable-shop")
                .userA("alice", request -> request.header("Authorization", "Bearer " + AuthSupport.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + AuthSupport.BOB_TOKEN))
                .includePaths("/api/**")
                .excludePaths("/api/health", "/api/auth/**")
                .reportTo(REPORT_DIR)
                .failOnVulnerabilities(false);
    }

    @Test
    void catchesEveryPlantedIdorWithCanaryEvidence(AuditReport report) {
        assertEquals(5, report.totalEndpoints());
        assertEquals(4, report.vulnerableCount());
        assertEquals(0, report.safeCount());
        assertEquals(1, report.publicAllowedCount());
        assertEquals(0, report.unverifiedCount());
        assertEquals(4, report.verifiedCount());
        assertTrue(report.hasVulnerabilities());

        Map<String, Finding> findings = report.findings().stream()
                .collect(Collectors.toMap(
                        finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                        Function.identity()));

        Finding getOrder = findings.get("GET /api/orders/{id}");
        assertEquals(FindingStatus.VULNERABLE, getOrder.status());
        assertEquals(200, getOrder.responseStatus());
        assertTrue(getOrder.requestSummary().startsWith("GET /api/orders/"));
        assertTrue(getOrder.requestSummary().endsWith(" as bob"));
        assertTrue(getOrder.evidence().contains("Owner canary 'OC-CANARY-"), getOrder.evidence());
        assertTrue(getOrder.evidence().contains("present in the HTTP 200 response to User B"), getOrder.evidence());

        Finding putOrder = findings.get("PUT /api/orders/{id}");
        assertEquals(FindingStatus.VULNERABLE, putOrder.status());
        assertEquals(200, putOrder.responseStatus());
        assertTrue(putOrder.evidence().contains("attacker canary 'OC-ATTACK-"), putOrder.evidence());
        assertTrue(putOrder.evidence().contains("owner canary 'OC-CANARY-"), putOrder.evidence());
        assertTrue(putOrder.evidence().contains("follow-up GET contained attacker canary 'OC-ATTACK-"), putOrder.evidence());

        Finding deleteOrder = findings.get("DELETE /api/orders/{id}");
        assertEquals(FindingStatus.VULNERABLE, deleteOrder.status());
        assertEquals(204, deleteOrder.responseStatus());
        assertTrue(deleteOrder.evidence().contains("after User B's DELETE"), deleteOrder.evidence());
        assertTrue(deleteOrder.evidence().contains("follow-up GET returned HTTP 404"), deleteOrder.evidence());
        assertTrue(deleteOrder.evidence().contains("(resource removed)"), deleteOrder.evidence());
        assertTrue(deleteOrder.evidence().contains("owner canary 'OC-CANARY-"), deleteOrder.evidence());
        assertTrue(deleteOrder.requestSummary().startsWith("DELETE /api/orders/"), deleteOrder.requestSummary());

        Finding getItem = findings.get("GET /api/orders/{orderId}/items/{itemId}");
        assertEquals(FindingStatus.VULNERABLE, getItem.status());
        assertEquals(200, getItem.responseStatus());
        assertTrue(getItem.evidence().contains("Owner canary 'OC-CANARY-"), getItem.evidence());
        assertTrue(getItem.evidence().contains("present in the HTTP 200 response to User B"), getItem.evidence());

        Finding product = findings.get("GET /api/products/{id}");
        assertEquals(FindingStatus.PUBLIC_ALLOWED, product.status());
        assertEquals(0, product.responseStatus());
        assertTrue(product.evidence().contains("@PublicEndpoint"), product.evidence());
        assertTrue(product.evidence().contains("intentionally readable"), product.evidence());
    }

    @Test
    void writesJsonAndHtmlReportsFromTheLiveAudit(AuditReport report) throws IOException {
        Path jsonPath = REPORT_DIR.resolve(DefaultReportWriter.JSON_FILE_NAME);
        Path htmlPath = REPORT_DIR.resolve(DefaultReportWriter.HTML_FILE_NAME);
        assertTrue(Files.exists(jsonPath));
        assertTrue(Files.exists(htmlPath));

        JsonNode json = new ObjectMapper().readTree(Files.readString(jsonPath));
        assertEquals("vulnerable-shop", json.path("appName").asText());
        assertEquals(5, json.path("summary").path("totalEndpoints").asInt());
        assertEquals(4, json.path("summary").path("verifiedEndpoints").asInt());
        assertEquals(4, json.path("summary").path("vulnerable").asInt());
        assertEquals(0, json.path("summary").path("unverified").asInt());
        assertEquals(5, json.path("findings").size());
        assertTrue(Files.readString(jsonPath).contains("\"status\": \"VULNERABLE\""));

        String html = Files.readString(htmlPath);
        assertTrue(html.contains("vulnerable-shop"));
        assertTrue(html.contains("4 confirmed vulnerabilities found"));
        assertTrue(html.contains("Verified: 4 of 5 endpoints"));
        assertFalse(html.contains("Coverage warning."));
        assertEquals(4, report.vulnerableCount());
    }
}
