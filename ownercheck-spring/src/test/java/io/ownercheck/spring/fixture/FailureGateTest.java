package io.ownercheck.spring.fixture;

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
}
