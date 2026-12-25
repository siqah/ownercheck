package io.ownercheck.spring;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.report.DefaultReportWriter;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Thrown by {@link OwnerCheck.Builder#run()} when a configured failure gate trips:
 * at least one vulnerability was confirmed ({@code failOnVulnerabilities(true)}) or at
 * least one in-scope endpoint could not be verified ({@code failOnUnverified(true)}).
 *
 * <p>Both reports are always written before this exception is thrown. Callers can inspect
 * {@link #report()} to see which gate tripped and why endpoints were unverified.</p>
 */
public final class OwnerCheckFailureException extends RuntimeException {

    private final AuditReport report;
    private final Path reportDirectory;

    public OwnerCheckFailureException(AuditReport report, Path reportDirectory) {
        this(report, reportDirectory, messageFor(report, reportDirectory, true, false));
    }

    private OwnerCheckFailureException(AuditReport report, Path reportDirectory, String message) {
        super(message);
        this.report = Objects.requireNonNull(report, "report");
        this.reportDirectory = Objects.requireNonNull(reportDirectory, "reportDirectory");
    }

    static OwnerCheckFailureException forGates(
            AuditReport report, Path reportDirectory, boolean vulnerabilities, boolean unverified) {
        if (!vulnerabilities && !unverified) {
            throw new IllegalArgumentException("At least one failure gate must be active");
        }
        return new OwnerCheckFailureException(
                report, reportDirectory, messageFor(report, reportDirectory, vulnerabilities, unverified));
    }

    public AuditReport report() {
        return report;
    }

    public Path reportDirectory() {
        return reportDirectory;
    }

    private static String messageFor(
            AuditReport report, Path reportDirectory, boolean vulnerabilities, boolean unverified) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(reportDirectory, "reportDirectory");
        StringBuilder message = new StringBuilder("ownercheck ");
        if (vulnerabilities) {
            int count = report.vulnerableCount();
            message.append("confirmed ").append(count)
                    .append(count == 1 ? " vulnerability" : " vulnerabilities");
        }
        if (vulnerabilities && unverified) {
            message.append(" and ");
        }
        if (unverified) {
            int total = report.totalEndpoints();
            message.append("could not verify ").append(report.unverifiedCount())
                    .append(" of ").append(total).append(total == 1 ? " endpoint" : " endpoints");
        }
        message.append(" in ").append(report.appName())
                .append(". Report: ")
                .append(reportDirectory.resolve(DefaultReportWriter.HTML_FILE_NAME).toAbsolutePath());
        return message.toString();
    }
}
