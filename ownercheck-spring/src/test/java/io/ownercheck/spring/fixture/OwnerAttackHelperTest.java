package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.junit.OwnerAttack;
import io.ownercheck.spring.junit.OwnerCheckConfigurer;
import io.ownercheck.spring.junit.OwnerCheckTest;
import org.junit.jupiter.api.Test;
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
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
@OwnerCheckTest
class OwnerAttackHelperTest implements OwnerCheckConfigurer {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @Override
    public OwnerCheck.Builder configureOwnerCheck() {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-owner-attack")
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths("/api/flagged/**")
                .reportTo(Path.of("target", "ownercheck-fixture-owner-attack"))
                .failOnVulnerabilities(false);
    }

    @OwnerAttack(endpoint = "/api/flagged/{id}", method = "PUT")
    Object flaggedAttack() {
        return Map.of("status", "OC-ATTACK-CANARY-helper");
    }

    @Test
    void extensionRegistersOwnerAttackHelpersAndProvesTheStateChange(AuditReport report) {
        assertEquals(2, report.totalEndpoints());
        assertEquals(1, report.vulnerableCount());
        assertEquals(1, report.safeCount());
        assertEquals(0, report.unverifiedCount());
        assertEquals(0, report.publicAllowedCount());

        Finding put = finding(report, "PUT /api/flagged/{id}");
        assertEquals(FindingStatus.VULNERABLE, put.status());
        assertEquals(200, put.responseStatus());
        assertTrue(put.evidence().contains(
                "follow-up GET contained attacker canary 'OC-ATTACK-CANARY-helper'"), put.evidence());

        Finding get = finding(report, "GET /api/flagged/{id}");
        assertEquals(FindingStatus.SAFE, get.status());
        assertEquals(404, get.responseStatus());
    }

    private static Finding finding(AuditReport report, String key) {
        return report.findings().stream()
                .collect(Collectors.toMap(
                        finding -> finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate(),
                        Function.identity()))
                .get(key);
    }
}
