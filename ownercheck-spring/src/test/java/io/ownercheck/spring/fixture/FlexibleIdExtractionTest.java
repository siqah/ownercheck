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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class FlexibleIdExtractionTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void uuidKeyIsExtractedWithoutConfiguration() {
        AuditReport report = builder("/api/tickets/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/tickets/{ticketId}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(0, report.unverifiedCount());
        assertTrue(report.findings().get(0).requestSummary().contains("/api/tickets/ticket-"), get.requestSummary());
    }

    @Test
    void orderIdKeyIsExtractedWithoutConfiguration() {
        AuditReport report = builder("/api/receipts/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/receipts/{receiptId}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(0, report.unverifiedCount());
        assertTrue(report.findings().get(0).requestSummary().contains("/api/receipts/"), get.requestSummary());
    }

    @Test
    void nestedIdIsUnverifiedWithoutConfiguration() {
        AuditReport report = builder("/api/wrapped/**").failOnVulnerabilities(false).run();

        Finding get = finding(report, "GET /api/wrapped/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("No seed data"), get.evidence());
        assertTrue(get.evidence().contains("no id was found in JSON paths"), get.evidence());
        assertTrue(get.evidence().contains("data.id"), get.evidence());
    }

    @Test
    void perTargetIdPathExtractsNestedId() {
        AuditReport report = builder("/api/wrapped/**")
                .failOnVulnerabilities(false)
                .idPath("api/wrapped/{id}/", "data.item.id")
                .run();

        Finding get = finding(report, "GET /api/wrapped/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(200, get.responseStatus());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void globalIdPathAppliesToTargetsWithoutPerTargetOverride() {
        AuditReport report = builder("/api/wrapped/**")
                .failOnVulnerabilities(false)
                .idPath("data.item.id")
                .run();

        Finding get = finding(report, "GET /api/wrapped/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(0, report.unverifiedCount());
    }

    @Test
    void configuredIdPathMissingFromResponseBecomesUnverified() {
        AuditReport report = builder("/api/wrapped/**")
                .failOnVulnerabilities(false)
                .idPath("/api/wrapped/{id}", "data.missing.id")
                .run();

        Finding get = finding(report, "GET /api/wrapped/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("no id was found at configured JSON path 'data.missing.id'"),
                get.evidence());
    }

    @Test
    void configuredNumericPathSyntaxErrorIsRejectedByBuilder() {
        OwnerCheck.Builder builder = builder("/api/wrapped/**");

        assertThrows(IllegalArgumentException.class, () -> builder.idPath("data.items[x].id"));
        assertThrows(IllegalArgumentException.class, () -> builder.idPath("/api/wrapped/{id}", "data.]"));
        assertThrows(IllegalArgumentException.class, () -> builder.idPath("   "));
        assertThrows(IllegalArgumentException.class, () -> builder.idBindings("/api/composite/{id}", Map.of()));
    }

    @Test
    void compositeIdBindingsBindPathAndQueryParametersFromOneResponse() {
        AuditReport report = builder("/api/composite/**")
                .failOnVulnerabilities(false)
                .idBindings("/api/composite/{id}", Map.of(
                        "id", "data.recordId",
                        "tenantId", "data.tenantId",
                        "scopeId", "data.scopeId"))
                .run();

        Finding get = finding(report, "GET /api/composite/{id}");
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(200, get.responseStatus());
        assertEquals(0, report.unverifiedCount());
        assertTrue(get.requestSummary().contains("tenantId=tenant-a"), get.requestSummary());
        assertTrue(get.requestSummary().contains("scopeId=scope-a"), get.requestSummary());
    }

    @Test
    void compositeIdBindingsMissingTargetParameterBecomesUnverified() {
        AuditReport report = builder("/api/composite/**")
                .failOnVulnerabilities(false)
                .idBindings("/api/composite/{id}", Map.of(
                        "id", "data.recordId",
                        "tenantId", "data.tenantId"))
                .run();

        Finding get = finding(report, "GET /api/composite/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("could not bind parameter(s)"), get.evidence());
        assertTrue(get.evidence().contains("scopeId"), get.evidence());
    }

    @Test
    void compositeIdBindingsMissingJsonPathBecomesUnverifiedWithExactMapping() {
        AuditReport report = builder("/api/composite/**")
                .failOnVulnerabilities(false)
                .idBindings("/api/composite/{id}", Map.of(
                        "id", "data.recordId",
                        "tenantId", "data.tenantId",
                        "scopeId", "data.nope"))
                .run();

        Finding get = finding(report, "GET /api/composite/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("could not extract id binding(s)"), get.evidence());
        assertTrue(get.evidence().contains("scopeId -> data.nope"), get.evidence());
    }

    @Test
    void compositeIdBindingsRejectUnknownTargetParameter() {
        AuditReport report = builder("/api/composite/**")
                .failOnVulnerabilities(false)
                .idBindings("/api/composite/{id}", Map.of(
                        "id", "data.recordId",
                        "tenantId", "data.tenantId",
                        "scopeId", "data.scopeId",
                        "bogus", "data.bogus"))
                .run();

        Finding get = finding(report, "GET /api/composite/{id}");
        assertEquals(FindingStatus.UNVERIFIED, get.status());
        assertEquals(0, get.responseStatus());
        assertTrue(get.evidence().contains("idBindings references parameter(s) [bogus]"), get.evidence());
        assertTrue(get.evidence().contains("not path variables or query parameters"), get.evidence());
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-id-extraction")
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
