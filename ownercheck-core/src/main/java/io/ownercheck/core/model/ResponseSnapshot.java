package io.ownercheck.core.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Framework-independent view of one attack response, plus optional post-attack
 * mutation observation produced by the executor.
 *
 * @param ownerBaselineBody User A's representation of the same resource, used for
 *                          structured leak proof when the canary field is omitted
 */
public record ResponseSnapshot(
        int httpStatus,
        String body,
        Map<String, String> headers,
        MutationObservation mutation,
        String ownerBaselineBody) {

    public ResponseSnapshot {
        if (httpStatus < 0) {
            throw new IllegalArgumentException("httpStatus must not be negative");
        }
        body = body == null ? "" : body;
        headers = headers == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(headers));
        mutation = mutation == null ? MutationObservation.notObserved() : mutation;
        ownerBaselineBody = ownerBaselineBody == null ? "" : ownerBaselineBody;
    }

    public ResponseSnapshot(int httpStatus, String body, Map<String, String> headers, MutationObservation mutation) {
        this(httpStatus, body, headers, mutation, "");
    }

    public ResponseSnapshot(int httpStatus, String body) {
        this(httpStatus, body, Map.of(), MutationObservation.notObserved(), "");
    }

    public static ResponseSnapshot of(int httpStatus, String body) {
        return new ResponseSnapshot(httpStatus, body);
    }

    /** True when this snapshot's response is a 2xx status. */
    public boolean successful() {
        return httpStatus >= 200 && httpStatus < 300;
    }
}
