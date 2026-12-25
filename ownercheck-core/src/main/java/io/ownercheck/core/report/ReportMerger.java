package io.ownercheck.core.report;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.Finding;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Combines findings from several audit runs that share one report directory. */
public final class ReportMerger {

    private ReportMerger() {
    }

    /**
     * Merges {@code incoming} into {@code existing}. Findings are keyed by HTTP method
     * and path template; the incoming finding wins when both reports cover the same
     * endpoint.
     */
    public static AuditReport merge(AuditReport existing, AuditReport incoming) {
        Objects.requireNonNull(incoming, "incoming");
        if (existing == null) {
            return incoming;
        }
        Map<String, Finding> byKey = new LinkedHashMap<>();
        for (Finding finding : existing.findings()) {
            byKey.put(key(finding), finding);
        }
        for (Finding finding : incoming.findings()) {
            byKey.put(key(finding), finding);
        }
        String appName = incoming.appName().equals(existing.appName())
                ? incoming.appName()
                : existing.appName() + "+" + incoming.appName();
        return AuditReport.of(appName, incoming.timestamp(), new ArrayList<>(byKey.values()));
    }

    private static String key(Finding finding) {
        return finding.endpoint().httpMethod() + " " + finding.endpoint().pathTemplate();
    }
}
