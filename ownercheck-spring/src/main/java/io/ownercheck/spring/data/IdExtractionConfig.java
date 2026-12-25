package io.ownercheck.spring.data;

import io.ownercheck.spring.support.EndpointPaths;
import io.ownercheck.spring.support.JsonPaths;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Configures how Tier 1/2 creation responses are turned into the parameter bindings
 * needed to attack a target route.
 *
 * <p>By default a single id is read from common JSON keys ({@code id}, {@code uuid},
 * {@code orderId}, the target's last path-variable name, {@code data.id}) or the
 * {@code Location} header. {@code idPath} overrides that lookup with an explicit JSON
 * path; {@code bindings} extracts several target parameters from one response.</p>
 */
public final class IdExtractionConfig {

    private String defaultIdPath;
    private final Map<String, String> idPathsByTarget = new LinkedHashMap<>();
    private final Map<String, Map<String, String>> bindingsByTarget = new LinkedHashMap<>();

    /** Sets the default JSON path used to read the created id for every target. */
    public IdExtractionConfig defaultIdPath(String jsonPath) {
        this.defaultIdPath = requirePath(jsonPath);
        return this;
    }

    /** Sets the JSON path used to read the created id for one target path template. */
    public IdExtractionConfig idPath(String targetPathTemplate, String jsonPath) {
        String target = EndpointPaths.normalize(targetPathTemplate);
        idPathsByTarget.put(target, requirePath(jsonPath));
        return this;
    }

    /**
     * Maps target parameter names (path variables or query parameters) to JSON paths in
     * the creating POST response. All mapped values must resolve to non-blank scalars.
     */
    public IdExtractionConfig bindings(String targetPathTemplate, Map<String, String> parameterToJsonPath) {
        String target = EndpointPaths.normalize(targetPathTemplate);
        Objects.requireNonNull(parameterToJsonPath, "parameterToJsonPath");
        if (parameterToJsonPath.isEmpty()) {
            throw new IllegalArgumentException("idBindings must contain at least one parameter");
        }
        Map<String, String> copy = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : parameterToJsonPath.entrySet()) {
            String parameter = entry.getKey();
            if (parameter == null || parameter.isBlank()) {
                throw new IllegalArgumentException("idBindings parameter name must not be blank");
            }
            copy.put(parameter.trim(), requirePath(entry.getValue()));
        }
        bindingsByTarget.put(target, Collections.unmodifiableMap(copy));
        return this;
    }

    /** Returns the extraction settings that apply to a target path template. */
    public TargetConfig forTarget(String targetPathTemplate) {
        String target = EndpointPaths.normalize(targetPathTemplate);
        String explicitPath = idPathsByTarget.containsKey(target)
                ? idPathsByTarget.get(target)
                : defaultIdPath;
        Map<String, String> bindings = bindingsByTarget.get(target);
        return new TargetConfig(explicitPath, bindings == null ? Map.of() : bindings);
    }

    private static String requirePath(String jsonPath) {
        Objects.requireNonNull(jsonPath, "jsonPath");
        String trimmed = jsonPath.trim();
        JsonPaths.validate(trimmed);
        return trimmed;
    }

    /** Extraction settings for one target path template. */
    public record TargetConfig(String explicitIdPath, Map<String, String> bindings) {
        public TargetConfig {
            bindings = bindings == null
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(bindings));
        }

        public boolean hasBindings() {
            return !bindings.isEmpty();
        }
    }
}
