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
 * Dependency-free report writer producing {@code ownercheck-report.json} and
 * {@code ownercheck-report.html}. Both outputs highlight verified versus unverified
 * endpoints at the top so a clean-looking run cannot hide untested routes.
 */
public final class DefaultReportWriter implements ReportWriter {

    public static final String JSON_FILE_NAME = "ownercheck-report.json";
    public static final String HTML_FILE_NAME = "ownercheck-report.html";
    public static final String SCHEMA_VERSION = "1.0";

    @Override
    public void write(AuditReport report, Path outputDir) {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(outputDir, "outputDir");
        try {
            Files.createDirectories(outputDir);
            Files.writeString(outputDir.resolve(JSON_FILE_NAME), toJson(report), StandardCharsets.UTF_8);
            Files.writeString(outputDir.resolve(HTML_FILE_NAME), toHtml(report), StandardCharsets.UTF_8);
            new SarifReportWriter().write(report, outputDir);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write ownercheck report to " + outputDir.toAbsolutePath(), e);
        }
    }

    /** Renders the stable JSON report format consumed by CI integrations. */
    public String toJson(AuditReport report) {
        Objects.requireNonNull(report, "report");
        StringBuilder json = new StringBuilder(2048);
        json.append("{\n");
        json.append("  \"schemaVersion\": ").append(jsonString(SCHEMA_VERSION)).append(",\n");
        json.append("  \"generatedAt\": ").append(jsonString(report.timestamp().toString())).append(",\n");
        json.append("  \"appName\": ").append(jsonString(report.appName())).append(",\n");
        json.append("  \"summary\": {\n");
        json.append("    \"totalEndpoints\": ").append(report.totalEndpoints()).append(",\n");
        json.append("    \"verifiedEndpoints\": ").append(report.verifiedCount()).append(",\n");
        json.append("    \"vulnerable\": ").append(report.vulnerableCount()).append(",\n");
        json.append("    \"safe\": ").append(report.safeCount()).append(",\n");
        json.append("    \"publicAllowed\": ").append(report.publicAllowedCount()).append(",\n");
        json.append("    \"unverified\": ").append(report.unverifiedCount()).append("\n");
        json.append("  },\n");
        json.append("  \"findings\": [\n");
        for (int i = 0; i < report.findings().size(); i++) {
            Finding finding = report.findings().get(i);
            json.append("    {\n");
            json.append("      \"status\": ").append(jsonString(finding.status().name())).append(",\n");
            json.append("      \"httpMethod\": ").append(jsonString(finding.endpoint().httpMethod().name())).append(",\n");
            json.append("      \"pathTemplate\": ").append(jsonString(finding.endpoint().pathTemplate())).append(",\n");
            json.append("      \"requestSummary\": ").append(jsonString(finding.requestSummary())).append(",\n");
            json.append("      \"responseStatus\": ").append(finding.responseStatus()).append(",\n");
            json.append("      \"evidence\": ").append(jsonString(finding.evidence())).append("\n");
            json.append("    }").append(i + 1 < report.findings().size() ? "," : "").append("\n");
        }
        json.append("  ]\n");
        json.append("}\n");
        return json.toString();
    }

    /** Renders a standalone HTML report with no external assets. */
    public String toHtml(AuditReport report) {
        Objects.requireNonNull(report, "report");
        StringBuilder html = new StringBuilder(8192);
        html.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        html.append("<meta charset=\"UTF-8\">\n");
        html.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
        html.append("<title>ownercheck report - ").append(html(report.appName())).append("</title>\n");
        html.append("<style>\n").append(CSS).append("</style>\n");
        html.append("</head>\n<body>\n<main class=\"page\">\n");

        html.append("<header class=\"hero\">\n");
        html.append("<p class=\"eyebrow\">ownercheck authorization audit</p>\n");
        html.append("<h1>").append(html(report.appName())).append("</h1>\n");
        html.append("<p class=\"meta\">Generated ").append(html(report.timestamp().toString())).append("</p>\n");
        html.append("</header>\n");

        html.append("<section class=\"verdict ").append(verdictClass(report)).append("\" aria-label=\"Overall result\">\n");
        html.append("<strong>").append(html(verdictTitle(report))).append("</strong>\n");
        html.append("<span>Verified: ").append(report.verifiedCount()).append(" of ").append(report.totalEndpoints())
                .append(" endpoints &middot; Unverified: ").append(report.unverifiedCount())
                .append(" &middot; Public allowed: ").append(report.publicAllowedCount()).append("</span>\n");
        html.append("</section>\n");

        if (report.unverifiedCount() > 0) {
            html.append("<aside class=\"notice\"><strong>Coverage warning.</strong> ")
                    .append(report.unverifiedCount())
                    .append(" endpoint(s) could not be verified. They are not safe just because no vulnerability was reported for them; see the evidence column.</aside>\n");
        }

        html.append("<section class=\"cards\" aria-label=\"Summary counts\">\n");
        card(html, "Verified", report.verifiedCount(), "tested (safe + vulnerable)", "card-verified");
        card(html, "Vulnerable", report.vulnerableCount(), "confirmed BOLA", "card-vulnerable");
        card(html, "Safe", report.safeCount(), "blocked or unchanged", "card-safe");
        card(html, "Public allowed", report.publicAllowedCount(), "explicitly public", "card-public");
        card(html, "Unverified", report.unverifiedCount(), "needs attention", "card-unverified");
        html.append("</section>\n");

        html.append("<section class=\"panel\" aria-label=\"Findings\">\n");
        html.append("<h2>Findings</h2>\n");
        html.append("<div class=\"table-wrap\">\n<table>\n<thead><tr>")
                .append("<th>Status</th><th>Request</th><th>Endpoint</th><th>HTTP</th><th>Evidence</th>")
                .append("</tr></thead>\n<tbody>\n");
        if (report.findings().isEmpty()) {
            html.append("<tr><td colspan=\"5\" class=\"empty\">No in-scope endpoints were discovered.</td></tr>\n");
        } else {
            for (Finding finding : report.findings()) {
                html.append("<tr>\n");
                html.append("<td><span class=\"badge ").append(statusClass(finding.status())).append("\">")
                        .append(finding.status().name()).append("</span></td>\n");
                html.append("<td class=\"mono\">").append(html(finding.requestSummary())).append("</td>\n");
                html.append("<td class=\"mono\"><span class=\"method\">")
                        .append(finding.endpoint().httpMethod().name()).append("</span> ")
                        .append(html(finding.endpoint().pathTemplate())).append("</td>\n");
                html.append("<td class=\"status-code\">")
                        .append(finding.responseStatus() == 0 ? "&mdash;" : finding.responseStatus())
                        .append("</td>\n");
                html.append("<td>").append(html(finding.evidence())).append("</td>\n");
                html.append("</tr>\n");
            }
        }
        html.append("</tbody>\n</table>\n</div>\n</section>\n");

        html.append("<footer>ownercheck v1 scope: horizontal privilege escalation (User B against User A's records). ")
                .append("It does not test vertical role escalation or business-logic flaws.</footer>\n");
        html.append("</main>\n</body>\n</html>\n");
        return html.toString();
    }

    private static void card(StringBuilder html, String label, int value, String hint, String cssClass) {
        html.append("<div class=\"card ").append(cssClass).append("\">")
                .append("<span class=\"card-value\">").append(value).append("</span>")
                .append("<span class=\"card-label\">").append(html(label)).append("</span>")
                .append("<span class=\"card-hint\">").append(html(hint)).append("</span>")
                .append("</div>\n");
    }

    private static String verdictTitle(AuditReport report) {
        if (report.vulnerableCount() > 0) {
            return report.vulnerableCount() + " confirmed "
                    + (report.vulnerableCount() == 1 ? "vulnerability" : "vulnerabilities") + " found";
        }
        if (report.unverifiedCount() > 0) {
            return "No confirmed vulnerabilities, with " + report.unverifiedCount() + " endpoint(s) unverified";
        }
        return "No confirmed cross-user vulnerabilities";
    }

    private static String verdictClass(AuditReport report) {
        if (report.vulnerableCount() > 0) {
            return "verdict-vulnerable";
        }
        if (report.unverifiedCount() > 0) {
            return "verdict-warn";
        }
        return "verdict-safe";
    }

    private static String statusClass(FindingStatus status) {
        return switch (status) {
            case VULNERABLE -> "badge-vulnerable";
            case SAFE -> "badge-safe";
            case PUBLIC_ALLOWED -> "badge-public";
            case UNVERIFIED -> "badge-unverified";
        };
    }

    static String jsonString(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder out = new StringBuilder(value.length() + 2);
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
        return out.toString();
    }

    static String html(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    private static final String CSS = """
            :root {
              --bg: #f3f5f8; --surface: #ffffff; --ink: #172033; --muted: #5d6878;
              --line: #dfe4ec; --navy: #12233f; --red: #b42318; --red-bg: #fdecea;
              --green: #16794a; --green-bg: #e8f6ee; --blue: #1d5fa8; --blue-bg: #e9f2fc;
              --amber: #9a5b00; --amber-bg: #fff4df; --radius: 14px;
            }
            * { box-sizing: border-box; }
            body {
              margin: 0; background: var(--bg); color: var(--ink);
              font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
              line-height: 1.5;
            }
            .page { max-width: 1180px; margin: 0 auto; padding: 32px 20px 56px; }
            .hero { background: var(--navy); color: #fff; padding: 28px 30px; border-radius: var(--radius); }
            .eyebrow { margin: 0 0 4px; text-transform: uppercase; letter-spacing: .12em; font-size: 12px; color: #a9c1e3; font-weight: 700; }
            h1 { margin: 0; font-size: 30px; line-height: 1.2; }
            .meta { margin: 8px 0 0; color: #c7d5e8; font-size: 13px; }
            .verdict {
              display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 20px;
              margin-top: 16px; padding: 16px 20px; border-radius: var(--radius); border: 1px solid var(--line);
            }
            .verdict strong { font-size: 17px; }
            .verdict span { font-size: 14px; }
            .verdict-vulnerable { background: var(--red-bg); border-color: #f4c7c3; color: var(--red); }
            .verdict-safe { background: var(--green-bg); border-color: #bfe3d0; color: var(--green); }
            .verdict-warn { background: var(--amber-bg); border-color: #f1d49a; color: var(--amber); }
            .notice {
              margin-top: 14px; padding: 12px 16px; border-radius: 10px;
              background: var(--amber-bg); color: #6f4300; border: 1px solid #f1d49a; font-size: 14px;
            }
            .cards { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; margin-top: 18px; }
            .card {
              background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
              padding: 16px 16px 14px; border-top: 4px solid var(--line);
            }
            .card-value { display: block; font-size: 30px; font-weight: 750; line-height: 1.1; }
            .card-label { display: block; font-weight: 650; margin-top: 6px; font-size: 14px; }
            .card-hint { display: block; color: var(--muted); font-size: 12px; }
            .card-verified { border-top-color: #486581; }
            .card-vulnerable { border-top-color: var(--red); }
            .card-safe { border-top-color: var(--green); }
            .card-public { border-top-color: var(--blue); }
            .card-unverified { border-top-color: #d18b16; }
            .panel { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); margin-top: 20px; padding: 22px; }
            .panel h2 { margin: 0 0 14px; font-size: 19px; }
            .table-wrap { overflow-x: auto; }
            table { width: 100%; border-collapse: collapse; font-size: 14px; }
            th { text-align: left; color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .06em; padding: 8px 10px; border-bottom: 1px solid var(--line); }
            td { padding: 12px 10px; border-bottom: 1px solid #edf0f5; vertical-align: top; }
            tr:last-child td { border-bottom: 0; }
            .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; overflow-wrap: anywhere; }
            .method { color: var(--muted); font-weight: 700; }
            .status-code { font-variant-numeric: tabular-nums; white-space: nowrap; }
            .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 750; letter-spacing: .04em; white-space: nowrap; }
            .badge-vulnerable { background: var(--red-bg); color: var(--red); }
            .badge-safe { background: var(--green-bg); color: var(--green); }
            .badge-public { background: var(--blue-bg); color: var(--blue); }
            .badge-unverified { background: var(--amber-bg); color: var(--amber); }
            .empty { text-align: center; color: var(--muted); padding: 28px; }
            footer { margin-top: 18px; color: var(--muted); font-size: 12.5px; padding: 0 4px; }
            @media (max-width: 900px) { .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
            @media (max-width: 560px) { .cards { grid-template-columns: 1fr; } .hero { padding: 22px 20px; } }
            @media print { body { background: #fff; } .page { padding: 0; } .hero { -webkit-print-color-adjust: exact; print-color-adjust: exact; } }
            """;
}
