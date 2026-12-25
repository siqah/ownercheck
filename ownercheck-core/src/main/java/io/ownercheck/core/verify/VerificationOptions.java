package io.ownercheck.core.verify;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Verification knobs that stay in {@code ownercheck-core} so leak rules do not
 * depend on Spring.
 */
public final class VerificationOptions {

    public static final Set<Integer> DEFAULT_DENIAL_STATUSES = Set.of(401, 403, 404);

    private final Set<Integer> denialStatuses;

    public VerificationOptions(Set<Integer> denialStatuses) {
        Objects.requireNonNull(denialStatuses, "denialStatuses");
        if (denialStatuses.isEmpty()) {
            throw new IllegalArgumentException("denialStatuses must not be empty");
        }
        Set<Integer> copy = new LinkedHashSet<>();
        for (Integer status : denialStatuses) {
            if (status == null || status < 100 || status > 599) {
                throw new IllegalArgumentException("denialStatuses must be HTTP status codes: " + status);
            }
            copy.add(status);
        }
        this.denialStatuses = Collections.unmodifiableSet(copy);
    }

    public static VerificationOptions defaults() {
        return new VerificationOptions(DEFAULT_DENIAL_STATUSES);
    }

    public Set<Integer> denialStatuses() {
        return denialStatuses;
    }

    public boolean isDenial(int status) {
        return denialStatuses.contains(status);
    }
}
