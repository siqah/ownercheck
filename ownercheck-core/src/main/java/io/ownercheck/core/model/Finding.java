package io.ownercheck.core.model;

import java.util.Objects;

/**
 * Result for one discovered endpoint.
 *
 * @param responseStatus HTTP status observed for the attack request, or {@code 0}
 *                       when no request was sent (for example {@code PUBLIC_ALLOWED}
 *                       or {@code UNVERIFIED} without a seed)
 * @param evidence       concrete proof (matched canary or observed state change) or
 *                       the honest reason no conclusion was possible
 */
public record Finding(
        FindingStatus status,
        EndpointSpec endpoint,
        String requestSummary,
        int responseStatus,
        String evidence) {

    public Finding {
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(requestSummary, "requestSummary");
        Objects.requireNonNull(evidence, "evidence");
        if (responseStatus < 0) {
            throw new IllegalArgumentException("responseStatus must not be negative");
        }
    }
}
