package io.ownercheck.spring.fixture;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.report.DefaultReportWriter;
import io.ownercheck.spring.OwnerCheck;
import io.ownercheck.spring.OwnerCheckFailureException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class FailureGateTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void throwsByDefaultWhenAVulnerabilityIsConfirmedButStillWritesBothReports() {
        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                OwnerCheck.with(mockMvc, handlerMapping)
                        .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                        .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                        .includePaths("/api/secrets/**")
                        .reportTo(reportDir)
                        .run());

        assertTrue(failure.report().hasVulnerabilities());
        assertEquals(1, failure.report().vulnerableCount());
        assertEquals(1, failure.report().totalEndpoints());
        assertEquals(reportDir, failure.reportDirectory());
        assertTrue(failure.getMessage().contains("confirmed 1 vulnerability"));
        assertTrue(Files.exists(reportDir.resolve(DefaultReportWriter.JSON_FILE_NAME)));
        assertTrue(Files.exists(reportDir.resolve(DefaultReportWriter.HTML_FILE_NAME)));
    }

    @Test
    void missingIdentityConfigurationFailsBeforeDiscovery() {
        IllegalStateException error = assertThrows(IllegalStateException.class, () ->
                OwnerCheck.with(mockMvc, handlerMapping)
                        .userA(request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                        .run());

        assertTrue(error.getMessage().contains("userB"));
    }

    @Test
    void unverifiedEndpointsDoNotFailWhenTheCoverageGateIsNotEnabled() {
        AuditReport report = builder("/api/unseeded/**").run();

        assertEquals(1, report.unverifiedCount());
        assertEquals(0, report.vulnerableCount());
        assertTrue(report.findings().get(0).evidence().contains("No seed data"));
        assertReportsWritten();
    }

    @Test
    void failOnUnverifiedThrowsAfterWritingReportsWithCoverageInTheMessage() {
        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                builder("/api/unseeded/**")
                        .failOnUnverified(true)
                        .run());

        assertEquals(1, failure.report().unverifiedCount());
        assertEquals(0, failure.report().vulnerableCount());
        assertEquals(reportDir, failure.reportDirectory());
        assertTrue(failure.getMessage().contains("could not verify 1 of 1 endpoint"), failure.getMessage());
        assertTrue(failure.getMessage().contains("in fixture-gates"), failure.getMessage());
        assertFalse(failure.getMessage().contains("confirmed"), failure.getMessage());
        assertReportsWritten();
    }

    @Test
    void failOnUnverifiedDoesNotThrowWhenEveryEndpointIsVerified() {
        AuditReport report = builder("/api/secrets/**", "/api/public/**")
                .failOnVulnerabilities(false)
                .failOnUnverified(true)
                .run();

        assertEquals(2, report.totalEndpoints());
        assertEquals(1, report.vulnerableCount());
        assertEquals(0, report.unverifiedCount());
        assertEquals(1, report.publicAllowedCount());
        assertReportsWritten();
    }

    @Test
    void bothGatesReportBothProblemsInOneFailure() {
        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                builder("/api/secrets/**", "/api/unseeded/**")
                        .failOnUnverified(true)
                        .run());

        assertEquals(2, failure.report().totalEndpoints());
        assertEquals(1, failure.report().vulnerableCount());
        assertEquals(1, failure.report().unverifiedCount());
        assertTrue(failure.getMessage().contains("confirmed 1 vulnerability"), failure.getMessage());
        assertTrue(failure.getMessage().contains("could not verify 1 of 2 endpoints"), failure.getMessage());
        assertTrue(failure.getMessage().contains("in fixture-gates"), failure.getMessage());
        assertReportsWritten();
    }

    @Test
    void multipleVulnerabilitiesArePluralizedInTheFailureMessage() {
        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                builder("/api/secrets/**", "/api/location/**").run());

        assertEquals(2, failure.report().vulnerableCount());
        assertTrue(failure.getMessage().contains("confirmed 2 vulnerabilities"), failure.getMessage());
        assertReportsWritten();
    }

    @Test
    void vulnerabilityGateDoesNotMentionUnverifiedCoverageWhenCoverageGateIsOff() {
        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                builder("/api/secrets/**", "/api/unseeded/**")
                        .failOnUnverified(false)
                        .run());

        assertEquals(1, failure.report().vulnerableCount());
        assertEquals(1, failure.report().unverifiedCount());
        assertTrue(failure.getMessage().contains("confirmed 1 vulnerability"), failure.getMessage());
        assertFalse(failure.getMessage().contains("could not verify"), failure.getMessage());
        assertReportsWritten();
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-gates")
                .userA("alice", request -> request.header("Authorization", "Bearer " + FixtureAuth.ALICE_TOKEN))
                .userB("bob", request -> request.header("Authorization", "Bearer " + FixtureAuth.BOB_TOKEN))
                .includePaths(includePaths)
                .reportTo(reportDir);
    }

    private void assertReportsWritten() {
        assertTrue(Files.exists(reportDir.resolve(DefaultReportWriter.JSON_FILE_NAME)));
        assertTrue(Files.exists(reportDir.resolve(DefaultReportWriter.HTML_FILE_NAME)));
    }
}
