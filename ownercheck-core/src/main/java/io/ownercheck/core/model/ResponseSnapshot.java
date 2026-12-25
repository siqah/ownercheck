package io.ownercheck.core.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Framework-independent view of one attack response, plus optional post-attack
 * mutation observation produced by the executor.
 */
public record ResponseSnapshot(
        int httpStatus,
        String body,
        Map<String, String> headers,
        MutationObservation mutation) {

    public ResponseSnapshot {
        if (httpStatus < 0) {
            throw new IllegalArgumentException("httpStatus must not be negative");
        }
        body = body == null ? "" : body;
        headers = headers == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(headers));
        mutation = mutation == null ? MutationObservation.notObserved() : mutation;
    }

    public ResponseSnapshot(int httpStatus, String body) {
        this(httpStatus, body, Map.of(), MutationObservation.notObserved());
    }

    public static ResponseSnapshot of(int httpStatus, String body) {
        return new ResponseSnapshot(httpStatus, body);
    }

    /** True when this snapshot's response is a 2xx status. */
    public boolean successful() {
        return httpStatus >= 200 && httpStatus < 300;
    }
}
