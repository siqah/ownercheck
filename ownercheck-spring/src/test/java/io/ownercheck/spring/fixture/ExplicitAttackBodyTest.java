package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.junit.OwnerAttack;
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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class ExplicitAttackBodyTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void mutationIsUnverifiedWhenAutoSynthesisCannotBuildAPayload() {
        AuditReport report = builder("/api/flagged/**").failOnVulnerabilities(false).run();

        Finding put = finding(report, "PUT /api/flagged/{id}");
        assertEquals(FindingStatus.UNVERIFIED, put.status());
        assertEquals(0, put.responseStatus());
        assertTrue(put.evidence().contains("Could not build an attack payload"), put.evidence());
        assertTrue(put.evidence().contains("no usable string field"), put.evidence());
        assertEquals(FindingStatus.SAFE, finding(report, "GET /api/flagged/{id}").status());
    }

    @Test
    void explicitAttackBodyEnablesVerificationWhenAutoSynthesisFails() {
        AuditReport report = builder("/api/flagged/**")
                .failOnVulnerabilities(false)
                .attackBody("PUT", "api/flagged/{id}/", () -> Map.of("status", "OC-ATTACK-CANARY-flag"))
                .run();

        Finding put = finding(report, "PUT /api/flagged/{id}");
        assertEquals(FindingStatus.VULNERABLE, put.status(), put.evidence());
        assertEquals(200, put.responseStatus());
        assertTrue(put.evidence().contains(
                "follow-up GET contained attacker canary 'OC-ATTACK-CANARY-flag'"), put.evidence());
        assertEquals(FindingStatus.SAFE, finding(report, "GET /api/flagged/{id}").status());
    }

    @Test
    void explicitAttackBodyOverridesAutomaticSynthesis() {
        AuditReport report = builder("/api/renamable/**")
                .failOnVulnerabilities(false)
                .attackBody("put", "/api/renamable/{id}", () -> Map.of("label", "EXPLICIT-ATTACK-CANARY-RENAME"))
                .run();

        Finding put = finding(report, "PUT /api/renamable/{id}");
        assertEquals(FindingStatus.VULNERABLE, put.status(), put.evidence());
        assertTrue(put.evidence().contains("attacker canary 'EXPLICIT-ATTACK-CANARY-RENAME'"), put.evidence());
        assertFalse(put.evidence().contains("OC-ATTACK-"), put.evidence());
        assertEquals(FindingStatus.SAFE, finding(report, "GET /api/renamable/{id}").status());
    }

    @Test
    void explicitAttackBodyWithoutCanaryMarkerLeavesStateChangeUnattributed() {
        AuditReport report = builder("/api/renamable/**")
                .failOnVulnerabilities(false)
                .attackBody("PUT", "/api/renamable/{id}", () -> Map.of("label", "plain-new-label"))
                .run();

        Finding put = finding(report, "PUT /api/renamable/{id}");
        assertEquals(FindingStatus.VULNERABLE, put.status(), put.evidence());
        assertEquals(200, put.responseStatus(), put.evidence());
        assertTrue(put.evidence().contains("JSON fields changed")
                || put.evidence().contains("label"), put.evidence());
    }

    @Test
    void failingExplicitAttackBodySupplierBecomesUnverified() {
        AuditReport report = builder("/api/flagged/**")
                .failOnVulnerabilities(false)
                .attackBody("PUT", "/api/flagged/{id}", () -> {
                    throw new IllegalStateException("no payload today");
                })
                .run();

        Finding put = finding(report, "PUT /api/flagged/{id}");
        assertEquals(FindingStatus.UNVERIFIED, put.status());
        assertEquals(0, put.responseStatus());
        assertTrue(put.evidence().contains("no payload today"), put.evidence());
        assertTrue(put.evidence().contains("explicit .attackBody(...) registration"), put.evidence());
    }

    @Test
    void nullExplicitAttackBodyBecomesUnverified() {
        AuditReport report = builder("/api/flagged/**")
                .failOnVulnerabilities(false)
                .attackBody("PUT", "/api/flagged/{id}", () -> null)
                .run();

        Finding put = finding(report, "PUT /api/flagged/{id}");
        assertEquals(FindingStatus.UNVERIFIED, put.status());
        assertEquals(0, put.responseStatus());
        assertTrue(put.evidence().contains("returned null"), put.evidence());
    }

    @Test
    void explicitAttackBodyWinsOverOwnerAttackAnnotation() {
        AuditReport report = builder("/api/flagged/**")
                .failOnVulnerabilities(false)
                .attackBody("PUT", "/api/flagged/{id}", () -> Map.of("status", "OC-ATTACK-CANARY-explicit-wins"))
                .attackBodyFrom(new AnnotatedAttackHelper())
                .run();

        Finding put = finding(report, "PUT /api/flagged/{id}");
        assertEquals(FindingStatus.VULNERABLE, put.status(), put.evidence());
        assertTrue(put.evidence().contains("OC-ATTACK-CANARY-explicit-wins"), put.evidence());
        assertFalse(put.evidence().contains("OC-ATTACK-CANARY-annotation"), put.evidence());
    }

    @Test
    void attackBodyRejectsNonMutationMethodsAndMissingSupplier() {
        OwnerCheck.Builder builder = builder("/api/flagged/**");

        assertThrows(IllegalArgumentException.class,
                () -> builder.attackBody("GET", "/api/flagged/{id}", Map::of));
        builder.attackBody("POST", "/api/flagged/{id}", Map::of);
        assertThrows(IllegalArgumentException.class,
                () -> builder.attackBody("SEND", "/api/flagged/{id}", Map::of));
        assertThrows(NullPointerException.class,
                () -> builder.attackBody("PUT", "/api/flagged/{id}", null));
        assertThrows(IllegalArgumentException.class,
                () -> builder.attackBody("PUT", "  ", Map::of));
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-attack-body")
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

    static class AnnotatedAttackHelper {
        @OwnerAttack(endpoint = "/api/flagged/{id}", method = "PUT")
        Object attack() {
            return Map.of("status", "OC-ATTACK-CANARY-annotation");
        }
    }
}
