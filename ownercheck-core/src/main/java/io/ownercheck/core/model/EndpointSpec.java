package io.ownercheck.core.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A discovered HTTP route that can be exercised by ownercheck.
 *
 * <p>The path template uses Spring MVC syntax, for example
 * {@code /api/orders/{id}} or {@code /api/orders/{orderId}/items/{itemId}}.
 * Capturing groups such as {@code {id:[0-9]+}} are accepted; the variable name
 * is stored without the regular expression.</p>
 */
public record EndpointSpec(
        HttpMethod httpMethod,
        String pathTemplate,
        List<String> pathVariables,
        List<String> queryParams,
        String requiredContentType) {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([^}/:]+)(?::[^}/]+)?}");

    public EndpointSpec {
        Objects.requireNonNull(httpMethod, "httpMethod");
        Objects.requireNonNull(pathTemplate, "pathTemplate");
        pathTemplate = pathTemplate.trim();
        if (!pathTemplate.startsWith("/")) {
            throw new IllegalArgumentException("pathTemplate must start with '/': " + pathTemplate);
        }
        if (pathTemplate.length() > 1 && pathTemplate.endsWith("/")) {
            pathTemplate = pathTemplate.substring(0, pathTemplate.length() - 1);
        }

        List<String> placeholders = placeholdersIn(pathTemplate);
        if (pathVariables == null || pathVariables.isEmpty()) {
            pathVariables = placeholders;
        } else {
            pathVariables = List.copyOf(requireDistinctNonBlank(pathVariables, "pathVariables"));
            if (!new LinkedHashSet<>(pathVariables).containsAll(placeholders)) {
                throw new IllegalArgumentException(
                        "pathVariables " + pathVariables + " do not describe path template " + pathTemplate);
            }
        }
        queryParams = queryParams == null
                ? List.of()
                : List.copyOf(requireDistinctNonBlank(queryParams, "queryParams"));

        if (requiredContentType != null) {
            requiredContentType = requiredContentType.trim();
            if (requiredContentType.isEmpty()) {
                requiredContentType = null;
            }
        }
    }

    /** Convenience constructor for endpoints without query parameters or a content type. */
    public EndpointSpec(HttpMethod httpMethod, String pathTemplate, List<String> pathVariables) {
        this(httpMethod, pathTemplate, pathVariables, List.of(), null);
    }

    /** Convenience constructor for endpoints without query parameters. */
    public EndpointSpec(HttpMethod httpMethod, String pathTemplate) {
        this(httpMethod, pathTemplate, List.of(), List.of(), null);
    }

    /** Returns the required request content type, if the mapping declares one. */
    public java.util.Optional<String> contentType() {
        return java.util.Optional.ofNullable(requiredContentType);
    }

    /**
     * Returns the path of the collection that would create this resource by removing
     * a trailing path-variable segment. For {@code /api/orders/{id}} this is
     * {@code /api/orders}; for a query-scoped collection endpoint it is unchanged.
     */
    public String collectionPath() {
        int slash = pathTemplate.lastIndexOf('/');
        if (slash >= 0 && slash < pathTemplate.length() - 1) {
            String lastSegment = pathTemplate.substring(slash + 1);
            if (lastSegment.startsWith("{") && lastSegment.endsWith("}")) {
                String parent = pathTemplate.substring(0, slash);
                return parent.isEmpty() ? "/" : parent;
            }
        }
        return pathTemplate;
    }

    /** Returns the variable names in the order they appear in the path template. */
    public List<String> placeholderNames() {
        return placeholdersIn(pathTemplate);
    }

    private static List<String> placeholdersIn(String template) {
        List<String> names = new ArrayList<>();
        Matcher matcher = PLACEHOLDER.matcher(template);
        while (matcher.find()) {
            names.add(matcher.group(1));
        }
        return List.copyOf(names);
    }

    private static List<String> requireDistinctNonBlank(List<String> values, String name) {
        List<String> copy = new ArrayList<>(values.size());
        Set<String> seen = new LinkedHashSet<>();
        for (String value : values) {
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException(name + " must not contain blank values");
            }
            String trimmed = value.trim();
            if (!seen.add(trimmed)) {
                throw new IllegalArgumentException(name + " must not contain duplicates: " + trimmed);
            }
            copy.add(trimmed);
        }
        return Collections.unmodifiableList(copy);
    }
}
