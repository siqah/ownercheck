package io.ownercheck.spring.discovery;

import java.util.Objects;

/**
 * A named {@code @RequestParam} declared by a handler.
 *
 * @param name     query parameter name
 * @param required whether Spring requires the parameter (false when disabled, defaulted,
 *                 or wrapped in {@code Optional})
 * @param type     declared Java parameter type, used for safe Tier 2 defaults
 */
public record QueryParameter(String name, boolean required, Class<?> type) {

    public QueryParameter {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("name must not be blank");
        }
        Objects.requireNonNull(type, "type");
    }
}
