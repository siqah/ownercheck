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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
@AutoConfigureMockMvc
class AfterAuditCleanupTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @TempDir
    Path reportDir;

    @Test
    void runsCleanupOnceAfterReportsAreWrittenWithTheReturnedReport() {
        AtomicInteger calls = new AtomicInteger();
        AtomicReference<AuditReport> captured = new AtomicReference<>();
        AtomicBoolean reportsExisted = new AtomicBoolean();

        AuditReport report = builder("/api/secrets/**")
                .failOnVulnerabilities(false)
                .afterAudit(completed -> {
                    calls.incrementAndGet();
                    captured.set(completed);
                    reportsExisted.set(Files.exists(reportDir.resolve(DefaultReportWriter.JSON_FILE_NAME))
                            && Files.exists(reportDir.resolve(DefaultReportWriter.HTML_FILE_NAME)));
                })
                .run();

        assertEquals(1, calls.get());
        assertSame(report, captured.get());
        assertTrue(reportsExisted.get());
        assertEquals(1, report.vulnerableCount());
        assertReportsWritten();
    }

    @Test
    void runsCleanupBeforeAFailureGateThrows() {
        AtomicInteger calls = new AtomicInteger();
        AtomicReference<AuditReport> captured = new AtomicReference<>();

        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                builder("/api/secrets/**")
                        .afterAudit(completed -> {
                            calls.incrementAndGet();
                            captured.set(completed);
                        })
                        .run());

        assertEquals(1, calls.get());
        assertSame(failure.report(), captured.get());
        assertEquals(1, failure.report().vulnerableCount());
        assertReportsWritten();
    }

    @Test
    void cleanupFailureIsSuppressedWhenAFailureGateAlreadyFails() {
        OwnerCheckFailureException failure = assertThrows(OwnerCheckFailureException.class, () ->
                builder("/api/secrets/**")
                        .afterAudit(completed -> {
                            throw new IllegalStateException("cleanup boom");
                        })
                        .run());

        assertEquals(1, failure.report().vulnerableCount());
        assertEquals(1, failure.getSuppressed().length);
        assertEquals("cleanup boom", failure.getSuppressed()[0].getMessage());
    }

    @Test
    void cleanupFailureIsWrappedWhenItIsTheOnlyFailureAndOtherCallbacksStillRun() {
        List<String> callbacksRun = new ArrayList<>();

        IllegalStateException failure = assertThrows(IllegalStateException.class, () ->
                builder("/api/secrets/**")
                        .failOnVulnerabilities(false)
                        .afterAudit(completed -> {
                            callbacksRun.add("first");
                            throw new IllegalStateException("cleanup boom");
                        })
                        .afterAudit(completed -> callbacksRun.add("second"))
                        .run());

        assertEquals("After-audit cleanup failed", failure.getMessage());
        assertInstanceOf(IllegalStateException.class, failure.getCause());
        assertEquals("cleanup boom", failure.getCause().getMessage());
        assertEquals(List.of("first", "second"), callbacksRun);
        assertReportsWritten();
    }

    private OwnerCheck.Builder builder(String... includePaths) {
        return OwnerCheck.with(mockMvc, handlerMapping)
                .appName("fixture-cleanup")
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
