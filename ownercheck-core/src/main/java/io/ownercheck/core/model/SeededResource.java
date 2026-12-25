package io.ownercheck.core.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * A record created for (or otherwise owned by) User A and later targeted by User B.
 *
 * <p>{@code parameterValues} is an optional binding map covering path variables and
 * query parameters. It exists so nested routes such as
 * {@code /api/orders/{orderId}/items/{itemId}} can carry both the parent order id and
 * the item id. For the common single-variable route, the four-argument constructor is
 * enough: the planner binds {@code resourceId} to the last path variable (or to the
 * only query parameter when the route has no path variables).</p>
 */
public record SeededResource(
        EndpointSpec endpoint,
        String ownerId,
        String resourceId,
        Set<String> canaryValues,
        Map<String, String> parameterValues) {

    public SeededResource {
        Objects.requireNonNull(endpoint, "endpoint");
        ownerId = requireText(ownerId, "ownerId");
        resourceId = requireText(resourceId, "resourceId");
        canaryValues = canaryValues == null
                ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(canaryValues));
        if (canaryValues.stream().anyMatch(value -> value == null || value.isBlank())) {
            throw new IllegalArgumentException("canaryValues must not contain null or blank values");
        }
        parameterValues = parameterValues == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(parameterValues));
    }

    /** Convenience constructor for resources that need no extra parameter bindings. */
    public SeededResource(EndpointSpec endpoint, String ownerId, String resourceId, Set<String> canaryValues) {
        this(endpoint, ownerId, resourceId, canaryValues, Map.of());
    }

    /** Returns the binding for {@code name}, or {@code null} when none was supplied. */
    public String parameterValue(String name) {
        return parameterValues.get(name);
    }

    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }
}
