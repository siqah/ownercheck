package io.ownercheck.core.report;

import io.ownercheck.core.model.AuditReport;

import java.nio.file.Path;

/** Writes an {@link AuditReport} in machine-readable and human-readable forms. */
public interface ReportWriter {

    /** Writes {@code ownercheck-report.json} and {@code ownercheck-report.html} into {@code outputDir}. */
    void write(AuditReport report, Path outputDir);
}
