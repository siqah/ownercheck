package io.ownercheck.spring;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.report.DefaultReportWriter;

import java.nio.file.Path;

/**
 * Thrown by {@link OwnerCheck.Builder#run()} when at least one vulnerability is
 * confirmed and {@code failOnVulnerabilities(true)} is active.
 */
public final class OwnerCheckFailureException extends RuntimeException {

    private final AuditReport report;
    private final Path reportDirectory;

    public OwnerCheckFailureException(AuditReport report, Path reportDirectory) {
        super("ownercheck confirmed " + report.vulnerableCount() + " vulnerability"
                + (report.vulnerableCount() == 1 ? "" : "ies")
                + " in " + report.appName() + ". Report: "
                + reportDirectory.resolve(DefaultReportWriter.HTML_FILE_NAME).toAbsolutePath());
        this.report = report;
        this.reportDirectory = reportDirectory;
    }

    public AuditReport report() {
        return report;
    }

    public Path reportDirectory() {
        return reportDirectory;
    }
}
