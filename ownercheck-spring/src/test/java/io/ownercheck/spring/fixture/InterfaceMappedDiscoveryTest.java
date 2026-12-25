package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.discovery.SpringEndpointDiscovery;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class InterfaceMappedDiscoveryTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void readsRequestBodyAndQueryAnnotationsFromImplementedInterfaces() {
        SpringEndpointDiscovery discovery = new SpringEndpointDiscovery(handlerMapping);
        Map<String, DiscoveredEndpoint> endpoints = discovery.discoverAll().stream()
                .collect(Collectors.toMap(DiscoveredEndpoint::key, Function.identity()));

        DiscoveredEndpoint creator = endpoints.get("POST /api/iface");
        assertNotNull(creator);
        assertTrue(creator.hasRequestBody());
        assertEquals(FixtureController.CreateSecretRequest.class, creator.requestBodyType());

        DiscoveredEndpoint queryTarget = endpoints.get("GET /api/iface-query");
        assertNotNull(queryTarget);
        assertTrue(queryTarget.spec().queryParams().contains("ifaceId"));
    }

    @Test
    void autoSeedsInterfaceDeclaredCreatorsAndCatchesThePlantedLeak() {
        AuditReport report = OwnerCheck.with(mockMvc, handlerMapping)
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths("/api/iface/**", "/api/iface")
                .ownerParam("ifaceId")
                .reportTo(reportDir)
                .failOnVulnerabilities(false)
                .run();

        Finding get = report.findings().stream()
                .filter(finding -> "GET /api/iface/{id}".equals(
                        finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate()))
                .findFirst()
                .orElseThrow();
        assertEquals(FindingStatus.VULNERABLE, get.status(), get.evidence());
        assertEquals(0, report.unverifiedCount());
        assertTrue(report.vulnerableCount() >= 1);
    }
}
