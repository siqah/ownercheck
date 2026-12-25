package io.ownercheck.core.model;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Aggregate result of an ownercheck run. There is exactly one {@link Finding} per
 * in-scope endpoint, so the four status counts always add up to both
 * {@code totalEndpoints} and {@code findings.size()}.
 */
public record AuditReport(
        Instant timestamp,
        String appName,
        int totalEndpoints,
        int vulnerableCount,
        int safeCount,
        int publicAllowedCount,
        int unverifiedCount,
        List<Finding> findings) {

    public AuditReport {
        Objects.requireNonNull(timestamp, "timestamp");
        Objects.requireNonNull(appName, "appName");
        if (appName.isBlank()) {
            throw new IllegalArgumentException("appName must not be blank");
        }
        Objects.requireNonNull(findings, "findings");
        findings = List.copyOf(findings);

        if (vulnerableCount < 0 || safeCount < 0 || publicAllowedCount < 0 || unverifiedCount < 0) {
            throw new IllegalArgumentException("Finding counts must not be negative");
        }
        if (totalEndpoints != findings.size()) {
            throw new IllegalArgumentException(
                    "totalEndpoints (" + totalEndpoints + ") must equal findings.size() (" + findings.size() + ")");
        }
        int sum = vulnerableCount + safeCount + publicAllowedCount + unverifiedCount;
        if (sum != findings.size()) {
            throw new IllegalArgumentException(
                    "Status counts (" + sum + ") must equal findings.size() (" + findings.size() + ")");
        }
        if (vulnerableCount != count(findings, FindingStatus.VULNERABLE)
                || safeCount != count(findings, FindingStatus.SAFE)
                || publicAllowedCount != count(findings, FindingStatus.PUBLIC_ALLOWED)
                || unverifiedCount != count(findings, FindingStatus.UNVERIFIED)) {
            throw new IllegalArgumentException("Status counts must match the statuses of the supplied findings");
        }
    }

    /** Builds a report and computes every count from the findings. */
    public static AuditReport of(String appName, Instant timestamp, List<Finding> findings) {
        Objects.requireNonNull(findings, "findings");
        List<Finding> copy = List.copyOf(findings);
        int vulnerable = count(copy, FindingStatus.VULNERABLE);
        int safe = count(copy, FindingStatus.SAFE);
        int publicAllowed = count(copy, FindingStatus.PUBLIC_ALLOWED);
        int unverified = count(copy, FindingStatus.UNVERIFIED);
        return new AuditReport(timestamp, appName, copy.size(), vulnerable, safe, publicAllowed, unverified, copy);
    }

    public static AuditReport of(String appName, List<Finding> findings) {
        return of(appName, Instant.now(), findings);
    }

    /**
     * Endpoints for which ownercheck reached a tested conclusion: {@code VULNERABLE}
     * or {@code SAFE}. Explicitly public endpoints are counted separately, and
     * untested endpoints are {@code UNVERIFIED}.
     */
    public int verifiedCount() {
        return vulnerableCount + safeCount;
    }

    public boolean hasVulnerabilities() {
        return vulnerableCount > 0;
    }

    private static int count(List<Finding> findings, FindingStatus status) {
        return (int) findings.stream().filter(finding -> finding.status() == status).count();
    }
}
