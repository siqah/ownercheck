package io.ownercheck.spring.attack;

import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.spring.junit.OwnerAttack;
import io.ownercheck.spring.support.EndpointPaths;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Explicit request bodies for {@code PUT}, {@code PATCH}, and {@code DELETE} attacks,
 * keyed by target method and path template.
 *
 * <p>Suppliers are invoked lazily, once per attacked endpoint. Annotation scanning
 * ({@code @OwnerAttack}) uses put-if-absent so configuration registered before scanning
 * wins for the same key.</p>
 */
public final class AttackBodyRegistry {

    private final Map<BodyKey, AttackBody> bodies = new LinkedHashMap<>();

    /** Registers or replaces an explicit attack body for a mutation target. */
    public AttackBodyRegistry register(
            HttpMethod method, String pathTemplate, Supplier<?> supplier, String origin) {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(supplier, "supplier");
        Objects.requireNonNull(origin, "origin");
        requireMutationMethod(method, origin);
        bodies.put(new BodyKey(method, EndpointPaths.normalize(pathTemplate)), new AttackBody(supplier, origin));
        return this;
    }

    /**
     * Scans the object's class hierarchy for {@code @OwnerAttack} methods. Existing
     * configuration wins over annotated helpers (annotations use put-if-absent).
     */
    public AttackBodyRegistry registerFrom(Object source) {
        Objects.requireNonNull(source, "source");
        for (Class<?> type = source.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
            for (Method method : type.getDeclaredMethods()) {
                OwnerAttack annotation = method.getAnnotation(OwnerAttack.class);
                if (annotation == null) {
                    continue;
                }
                if (Modifier.isStatic(method.getModifiers())) {
                    throw new IllegalArgumentException("@OwnerAttack method must be an instance method: " + describe(method));
                }
                if (method.getParameterCount() != 0) {
                    throw new IllegalArgumentException("@OwnerAttack method must have no parameters: " + describe(method));
                }
                method.trySetAccessible();
                if (!method.canAccess(source)) {
                    throw new IllegalArgumentException("Cannot access @OwnerAttack method: " + describe(method));
                }
                HttpMethod httpMethod = parseMethod(annotation.method(), method);
                requireMutationMethod(httpMethod, describe(method));
                String origin = "@OwnerAttack " + source.getClass().getSimpleName() + "." + method.getName() + "()";
                BodyKey key = new BodyKey(httpMethod, EndpointPaths.normalize(annotation.endpoint()));
                bodies.putIfAbsent(key, new AttackBody(() -> invoke(source, method), origin));
            }
        }
        return this;
    }

    /** Returns the explicit attack body for a mutation target, if one is registered. */
    public Optional<AttackBody> bodyFor(HttpMethod method, String pathTemplate) {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(pathTemplate, "pathTemplate");
        return Optional.ofNullable(bodies.get(new BodyKey(method, EndpointPaths.normalize(pathTemplate))));
    }

    private static void requireMutationMethod(HttpMethod method, String origin) {
        if (method != HttpMethod.PUT && method != HttpMethod.PATCH
                && method != HttpMethod.DELETE && method != HttpMethod.POST) {
            throw new IllegalArgumentException(
                    "Attack bodies must target POST, PUT, PATCH, or DELETE endpoints, got " + method + " (" + origin + ")");
        }
    }

    private static HttpMethod parseMethod(String rawMethod, Method method) {
        try {
            return HttpMethod.valueOf(rawMethod.trim().toUpperCase(Locale.ROOT));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    "Invalid @OwnerAttack method '" + rawMethod + "' on " + describe(method), e);
        }
    }

    private static Object invoke(Object source, Method method) {
        try {
            return method.invoke(source);
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("Cannot invoke @OwnerAttack method " + describe(method), e);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new AttackBodySupplierException("@OwnerAttack method " + describe(method) + " threw " + cause, cause);
        }
    }

    private static String describe(Method method) {
        return method.getDeclaringClass().getSimpleName() + "." + method.getName() + "()";
    }

    /** Key of a mutation target. */
    public record BodyKey(HttpMethod method, String pathTemplate) {
        public BodyKey {
            Objects.requireNonNull(method, "method");
            Objects.requireNonNull(pathTemplate, "pathTemplate");
        }
    }

    /** An explicit attack body supplier and a description of where it came from. */
    public record AttackBody(Supplier<?> bodySupplier, String origin) {
        public AttackBody {
            Objects.requireNonNull(bodySupplier, "bodySupplier");
            Objects.requireNonNull(origin, "origin");
        }
    }

    /** Thrown when an {@code @OwnerAttack} helper fails. */
    public static final class AttackBodySupplierException extends RuntimeException {
        public AttackBodySupplierException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
