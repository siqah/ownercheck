package io.ownercheck.spring.data;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.spring.junit.OwnerSeed;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Tier 1 seed configuration: explicit payload recipes keyed by creating endpoint, plus
 * ready-made {@link SeededResource}s declared by {@code @OwnerSeed} methods.
 */
public final class SeedRegistry {

    private final Map<RecipeKey, SeedRecipe> recipes = new LinkedHashMap<>();
    private final Map<RecipeKey, Map<String, String>> creatorQueries = new LinkedHashMap<>();
    private final Map<RecipeKey, SeededResource> directSeeds = new LinkedHashMap<>();

    /** Registers or replaces an explicit payload recipe for a POST creating endpoint. */
    public SeedRegistry registerRecipe(HttpMethod method, String pathTemplate, Supplier<?> supplier) {
        return registerRecipe(method, pathTemplate, supplier, null, "explicit seed recipe");
    }

    /**
     * Registers an explicit recipe with a caller-supplied canary set. Passing
     * {@code null} or an empty set falls back to scanning the payload for strings that
     * contain {@code CANARY} or start with {@code OC-}.
     */
    public SeedRegistry registerRecipe(
            HttpMethod method, String pathTemplate, Supplier<?> supplier, Set<String> canaryValues, String origin) {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(supplier, "supplier");
        if (method != HttpMethod.POST) {
            throw new IllegalArgumentException("Seed recipes must target POST creating endpoints, got " + method);
        }
        RecipeKey key = new RecipeKey(method, normalizePath(pathTemplate));
        recipes.put(key, new SeedRecipe(supplier, canaryValues == null ? null : Set.copyOf(canaryValues), origin));
        return this;
    }

    /**
     * Registers explicit query-parameter values for a POST creating endpoint. These
     * values are sent for Tier 1 recipes and Tier 2 auto-creation and override values
     * declared by {@code @OwnerSeed(query = ...)}.
     */
    public SeedRegistry registerQuery(HttpMethod method, String pathTemplate, Map<String, String> values) {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(values, "values");
        if (method != HttpMethod.POST) {
            throw new IllegalArgumentException(
                    "Seed query parameters must target POST creating endpoints, got " + method);
        }
        RecipeKey key = new RecipeKey(method, normalizePath(pathTemplate));
        creatorQueries.put(key, validateQueryValues(values, "seed query parameters"));
        return this;
    }

    /** Registers a ready-made seed for its own target endpoint. */
    public SeedRegistry registerDirectSeed(SeededResource seed) {
        Objects.requireNonNull(seed, "seed");
        directSeeds.put(recipeKey(seed.endpoint()), seed);
        return this;
    }

    /**
     * Scans the object's class hierarchy for {@code @OwnerSeed} methods. Existing
     * configuration wins over annotated helpers (annotations use put-if-absent).
     */
    public SeedRegistry registerFrom(Object source) {
        Objects.requireNonNull(source, "source");
        for (Class<?> type = source.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
            for (Method method : type.getDeclaredMethods()) {
                OwnerSeed annotation = method.getAnnotation(OwnerSeed.class);
                if (annotation == null) {
                    continue;
                }
                if (Modifier.isStatic(method.getModifiers())) {
                    throw new IllegalArgumentException("@OwnerSeed method must be an instance method: " + describe(method));
                }
                if (method.getParameterCount() != 0) {
                    throw new IllegalArgumentException("@OwnerSeed method must have no parameters: " + describe(method));
                }
                method.trySetAccessible();
                if (!method.canAccess(source)) {
                    throw new IllegalArgumentException("Cannot access @OwnerSeed method: " + describe(method));
                }
                if (SeededResource.class.isAssignableFrom(method.getReturnType())) {
                    Object value = invoke(source, method);
                    if (!(value instanceof SeededResource seed)) {
                        throw new IllegalArgumentException("@OwnerSeed method returned null SeededResource: " + describe(method));
                    }
                    directSeeds.putIfAbsent(recipeKey(seed.endpoint()), seed);
                } else {
                    HttpMethod creatorMethod = parseMethod(annotation.method(), method);
                    if (creatorMethod != HttpMethod.POST) {
                        throw new IllegalArgumentException(
                                "@OwnerSeed payload methods must target POST creating endpoints: " + describe(method));
                    }
                    RecipeKey key = new RecipeKey(creatorMethod, normalizePath(annotation.endpoint()));
                    String origin = "@OwnerSeed " + source.getClass().getSimpleName() + "." + method.getName();
                    Map<String, String> annotationQuery = parseOwnerSeedQuery(annotation.query(), describe(method));
                    recipes.putIfAbsent(key, new SeedRecipe(() -> invoke(source, method), null, origin));
                    if (!annotationQuery.isEmpty()) {
                        creatorQueries.putIfAbsent(key, annotationQuery);
                    }
                }
            }
        }
        return this;
    }

    /** Returns the explicit recipe for a creating endpoint, if one is registered. */
    public Optional<SeedRecipe> recipe(HttpMethod method, String pathTemplate) {
        return Optional.ofNullable(recipes.get(new RecipeKey(method, normalizePath(pathTemplate))));
    }

    /** Returns explicit query-parameter values for a creating endpoint, if registered. */
    public Optional<Map<String, String>> queryFor(HttpMethod method, String pathTemplate) {
        Objects.requireNonNull(method, "method");
        return Optional.ofNullable(creatorQueries.get(new RecipeKey(method, normalizePath(pathTemplate))));
    }

    /** Returns a ready-made seed whose endpoint exactly matches the target, if present. */
    public Optional<SeededResource> directSeedFor(EndpointSpec target) {
        return Optional.ofNullable(directSeeds.get(recipeKey(target)));
    }

    static String normalizePath(String pathTemplate) {
        return io.ownercheck.spring.support.EndpointPaths.normalize(pathTemplate);
    }

    private static Map<String, String> validateQueryValues(Map<String, String> values, String context) {
        Map<String, String> result = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : values.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException(context + " must not contain a blank query parameter name");
            }
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException(
                        context + " must not contain a blank value for query parameter '" + name.trim() + "'");
            }
            result.put(name.trim(), value);
        }
        return Collections.unmodifiableMap(result);
    }

    private static Map<String, String> parseOwnerSeedQuery(String[] entries, String methodDescription) {
        if (entries == null || entries.length == 0) {
            return Map.of();
        }
        Map<String, String> parsed = new LinkedHashMap<>();
        for (String entry : entries) {
            if (entry == null) {
                throw new IllegalArgumentException(
                        "@OwnerSeed query entries must not be null on " + methodDescription);
            }
            int separator = entry.indexOf('=');
            if (separator <= 0) {
                throw new IllegalArgumentException(
                        "@OwnerSeed query entry must use name=value syntax: '" + entry
                                + "' on " + methodDescription);
            }
            String name = entry.substring(0, separator).trim();
            String value = entry.substring(separator + 1).trim();
            if (name.isEmpty() || value.isEmpty()) {
                throw new IllegalArgumentException(
                        "@OwnerSeed query entry needs a non-blank name and value: '" + entry
                                + "' on " + methodDescription);
            }
            if (parsed.putIfAbsent(name, value) != null) {
                throw new IllegalArgumentException(
                        "@OwnerSeed has duplicate query parameter '" + name + "' on " + methodDescription);
            }
        }
        return Collections.unmodifiableMap(parsed);
    }

    private static RecipeKey recipeKey(EndpointSpec endpoint) {
        return new RecipeKey(endpoint.httpMethod(), normalizePath(endpoint.pathTemplate()));
    }

    private static HttpMethod parseMethod(String rawMethod, Method method) {
        try {
            return HttpMethod.valueOf(rawMethod.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    "Invalid @OwnerSeed method '" + rawMethod + "' on " + describe(method), e);
        }
    }

    private static Object invoke(Object source, Method method) {
        try {
            return method.invoke(source);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("Cannot invoke @OwnerSeed method " + describe(method), e);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new SeedSupplierException("@OwnerSeed method " + describe(method) + " threw " + cause, cause);
        }
    }

    private static String describe(Method method) {
        return method.getDeclaringClass().getSimpleName() + "." + method.getName() + "()";
    }

    /** Key of a creating endpoint. */
    public record RecipeKey(HttpMethod method, String pathTemplate) {
        public RecipeKey {
            Objects.requireNonNull(method, "method");
            Objects.requireNonNull(pathTemplate, "pathTemplate");
        }
    }

    /**
     * A Tier 1 payload recipe.
     *
     * @param canaryValues explicit canaries, or {@code null} to detect canary-marked
     *                     strings inside the payload
     */
    public record SeedRecipe(Supplier<?> payloadSupplier, Set<String> canaryValues, String origin) {
        public SeedRecipe {
            Objects.requireNonNull(payloadSupplier, "payloadSupplier");
            Objects.requireNonNull(origin, "origin");
            canaryValues = canaryValues == null || canaryValues.isEmpty() ? null : Set.copyOf(canaryValues);
        }
    }

    /** Thrown when a configured seed supplier or annotated helper fails. */
    public static final class SeedSupplierException extends RuntimeException {
        public SeedSupplierException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
