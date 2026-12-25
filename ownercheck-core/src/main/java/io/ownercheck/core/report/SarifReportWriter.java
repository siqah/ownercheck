package io.ownercheck.core.report;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Writes a SARIF 2.1.0 log beside the JSON and HTML reports. Dynamic strings are
 * escaped with the same JSON encoder used by {@link DefaultReportWriter}.
 */
public final class SarifReportWriter {

    public static final String SARIF_FILE_NAME = "ownercheck-report.sarif";

    public void write(AuditReport report, Path outputDir) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(outputDir, "outputDir");
        try {
            Files.createDirectories(outputDir);
            Files.writeString(outputDir.resolve(SARIF_FILE_NAME), toSarif(report), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write ownercheck SARIF report to " + outputDir.toAbsolutePath(), e);
        }
    }

    public String toSarif(AuditReport report) {
        Objects.requireNonNull(report, "report");
        StringBuilder json = new StringBuilder(2048);
        json.append("{\n");
        json.append("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
        json.append("  \"version\": \"2.1.0\",\n");
        json.append("  \"runs\": [\n");
        json.append("    {\n");
        json.append("      \"tool\": {\n");
        json.append("        \"driver\": {\n");
        json.append("          \"name\": \"ownercheck\",\n");
        json.append("          \"informationUri\": \"https://github.com/ownercheck/ownercheck\",\n");
        json.append("          \"rules\": [\n");
        json.append("            {\"id\": \"BOLA\", \"shortDescription\": {\"text\": \"Broken object level authorization\"}}\n");
        json.append("          ]\n");
        json.append("        }\n");
        json.append("      },\n");
        json.append("      \"invocations\": [{\"executionSuccessful\": true}],\n");
        json.append("      \"properties\": {\n");
        json.append("        \"appName\": ").append(DefaultReportWriter.jsonString(report.appName())).append(",\n");
        json.append("        \"verifiedEndpoints\": ").append(report.verifiedCount()).append(",\n");
        json.append("        \"vulnerable\": ").append(report.vulnerableCount()).append(",\n");
        json.append("        \"unverified\": ").append(report.unverifiedCount()).append(",\n");
        json.append("        \"publicAllowed\": ").append(report.publicAllowedCount()).append("\n");
        json.append("      },\n");
        json.append("      \"results\": [\n");
        boolean first = true;
        for (Finding finding : report.findings()) {
            if (finding.status() != FindingStatus.VULNERABLE && finding.status() != FindingStatus.UNVERIFIED) {
                continue;
            }
            if (!first) {
                json.append(",\n");
            }
            first = false;
            json.append("        {\n");
            json.append("          \"ruleId\": \"BOLA\",\n");
            json.append("          \"level\": ")
                    .append(DefaultReportWriter.jsonString(
                            finding.status() == FindingStatus.VULNERABLE ? "error" : "warning"))
                    .append(",\n");
            json.append("          \"message\": {\"text\": ")
                    .append(DefaultReportWriter.jsonString(
                            finding.status() + ": " + finding.requestSummary() + " — " + finding.evidence()))
                    .append("},\n");
            json.append("          \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ")
                    .append(DefaultReportWriter.jsonString(
                            finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate()))
                    .append("}}}]");
            json.append("\n        }");
        }
        json.append("\n      ]\n");
        json.append("    }\n");
        json.append("  ]\n");
        json.append("}\n");
        return json.toString();
    }
}
