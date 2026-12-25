package io.ownercheck.core.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One planned cross-user check: User B attempting to access or mutate a resource
 * that belongs to User A.
 */
public record TestCase(
        EndpointSpec endpoint,
        SeededResource resource,
        String actingUserId,
        Map<String, String> parameterValues) {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([^}/:]+)(?::[^}/]+)?}");

    public TestCase {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(actingUserId, "actingUserId");
        if (actingUserId.isBlank()) {
            throw new IllegalArgumentException("actingUserId must not be blank");
        }
        parameterValues = parameterValues == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(parameterValues));
    }

    /**
     * Creates a test case and resolves parameter bindings from the seed using
     * {@link #resolveBindings(EndpointSpec, SeededResource)}.
     */
    public TestCase(EndpointSpec endpoint, SeededResource resource, String actingUserId) {
        this(endpoint, resource, actingUserId, resolveBindings(endpoint, resource));
    }

    /**
     * Resolves the values required by {@code endpoint} from a seed.
     *
     * <p>Rules, in order:</p>
     * <ol>
     *   <li>An explicit entry in {@code seed.parameterValues} always wins.</li>
     *   <li>The last path variable falls back to {@code seed.resourceId}.</li>
     *   <li>A route without path variables and with exactly one query parameter falls
     *       back to {@code seed.resourceId} for that query parameter.</li>
     * </ol>
     *
     * <p>Unresolved parameters are simply absent from the returned map; callers can
     * inspect {@link #missingParameters(EndpointSpec, Map)}.</p>
     */
    public static Map<String, String> resolveBindings(EndpointSpec endpoint, SeededResource resource) {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(resource, "resource");

        Map<String, String> resolved = new LinkedHashMap<>();
        List<String> pathVariables = endpoint.pathVariables();
        for (int i = 0; i < pathVariables.size(); i++) {
            String name = pathVariables.get(i);
            String value = resource.parameterValues().get(name);
            if (isBlank(value) && i == pathVariables.size() - 1) {
                value = resource.resourceId();
            }
            if (!isBlank(value)) {
                resolved.put(name, value);
            }
        }

        List<String> queryParams = endpoint.queryParams();
        for (String name : queryParams) {
            String value = resource.parameterValues().get(name);
            if (isBlank(value) && pathVariables.isEmpty() && queryParams.size() == 1) {
                value = resource.resourceId();
            }
            if (isBlank(value) && pathVariables.isEmpty() && looksLikeIdName(name)) {
                value = resource.resourceId();
            }
            if (!isBlank(value)) {
                resolved.put(name, value);
            }
        }
        return Collections.unmodifiableMap(resolved);
    }

    /** Returns the endpoint's path and query parameters that have no bound value. */
    public static List<String> missingParameters(EndpointSpec endpoint, Map<String, String> values) {
        List<String> missing = new ArrayList<>();
        for (String name : endpoint.pathVariables()) {
            if (isBlank(values.get(name))) {
                missing.add(name);
            }
        }
        for (String name : endpoint.queryParams()) {
            if (isBlank(values.get(name))) {
                missing.add(name);
            }
        }
        return List.copyOf(missing);
    }

    /** Returns the endpoint's path parameters that have no bound value. */
    public List<String> missingParameters() {
        return missingParameters(endpoint, parameterValues);
    }

    /** Substitutes path placeholders using the resolved bindings. */
    public String resolvedPath() {
        Matcher matcher = PLACEHOLDER.matcher(endpoint.pathTemplate());
        StringBuilder result = new StringBuilder();
        while (matcher.find()) {
            String name = matcher.group(1);
            String value = parameterValues.get(name);
            matcher.appendReplacement(result, Matcher.quoteReplacement(value == null ? matcher.group() : value));
        }
        matcher.appendTail(result);
        return result.toString();
    }

    /** Returns path variable values in placeholder order for URI template expansion. */
    public List<String> pathVariableValues() {
        List<String> values = new ArrayList<>();
        for (String name : endpoint.pathVariables()) {
            String value = parameterValues.get(name);
            if (isBlank(value)) {
                throw new IllegalStateException("No binding for path variable '" + name + "'");
            }
            values.add(value);
        }
        return List.copyOf(values);
    }

    /** Returns values for the endpoint's query parameters, in declaration order. */
    public Map<String, String> queryParameters() {
        Map<String, String> values = new LinkedHashMap<>();
        for (String name : endpoint.queryParams()) {
            String value = parameterValues.get(name);
            if (isBlank(value)) {
                throw new IllegalStateException("No binding for query parameter '" + name + "'");
            }
            values.put(name, value);
        }
        return Collections.unmodifiableMap(values);
    }

    /** True for PUT, PATCH, DELETE, and POST-with-id checks. */
    public boolean mutating() {
        return switch (endpoint.httpMethod()) {
            case PUT, PATCH, DELETE -> true;
            case POST -> !endpoint.pathVariables().isEmpty() || !endpoint.queryParams().isEmpty();
            case GET -> false;
        };
    }

    /** True for GET checks. */
    public boolean readOnly() {
        return endpoint.httpMethod() == HttpMethod.GET;
    }

    /** Short human-readable description used in reports, including query parameters. */
    public String requestSummary() {
        StringBuilder summary = new StringBuilder()
                .append(endpoint.httpMethod())
                .append(' ')
                .append(resolvedPath());
        if (!endpoint.queryParams().isEmpty()) {
            StringBuilder query = new StringBuilder();
            for (String name : endpoint.queryParams()) {
                String value = parameterValues.get(name);
                if (value == null) {
                    continue;
                }
                if (query.length() > 0) {
                    query.append('&');
                }
                query.append(name).append('=').append(value);
            }
            if (query.length() > 0) {
                summary.append('?').append(query);
            }
        }
        return summary.append(" as ").append(actingUserId).toString();
    }

    private static boolean looksLikeIdName(String name) {
        return "id".equals(name) || name.endsWith("Id") || name.endsWith("_id");
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
