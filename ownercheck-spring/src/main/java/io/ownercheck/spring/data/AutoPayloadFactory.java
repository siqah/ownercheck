package io.ownercheck.spring.data;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.Type;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Builds a small, schema-shaped JSON payload for a controller's {@code @RequestBody}
 * type without invoking the application's own code.
 *
 * <p>The generated payload puts a unique canary into a normal string field (such as
 * {@code name}), uses safe scalar defaults for other fields, and leaves server-controlled
 * fields ({@code id}, {@code ownerId}, {@code status}, ...) empty. It intentionally
 * supports only simple DTOs; unsupported shapes fail with a clear reason so the endpoint
 * is reported as {@code UNVERIFIED} instead of being guessed at.</p>
 */
public final class AutoPayloadFactory {

    private static final int MAX_DEPTH = 3;

    /** Generates a payload for {@code bodyType}; fails if no field can carry the canary. */
    public GeneratedPayload generate(Class<?> bodyType, String canary) {
        Objects.requireNonNull(bodyType, "bodyType");
        Objects.requireNonNull(canary, "canary");
        if (canary.isBlank()) {
            throw new IllegalArgumentException("canary must not be blank");
        }

        Set<String> used = new java.util.LinkedHashSet<>();
        FieldValue root = buildTopLevel(bodyType, canary, used);
        if (!root.usedCanary()) {
            throw new PayloadGenerationException(
                    "Could not inject a canary into request body type " + bodyType.getName()
                            + ": no usable string field was found (server-controlled fields are left empty)");
        }
        return new GeneratedPayload(root.value(), Set.copyOf(used));
    }

    private FieldValue buildTopLevel(Class<?> bodyType, String canary, Set<String> used) {
        if (bodyType == String.class) {
            used.add(canary);
            return new FieldValue(canary, true);
        }
        if (Map.class.isAssignableFrom(bodyType) || bodyType == Object.class
                || JsonNode.class.isAssignableFrom(bodyType)) {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("name", canary);
            used.add(canary);
            return new FieldValue(map, true);
        }
        if (isUnsupportedRoot(bodyType)) {
            throw new PayloadGenerationException(
                    "Unsupported request body type " + bodyType.getSimpleName()
                            + "; provide an explicit .seed(...) payload or @OwnerSeed method");
        }
        if (isScalar(bodyType)) {
            return new FieldValue(defaultScalar(bodyType, false), false);
        }
        return buildObject(bodyType, canary, used, 0);
    }

    private FieldValue buildValue(
            Class<?> type, String jsonName, String fieldName, String canary, Set<String> used, int depth) {
        if (type == String.class) {
            return stringValue(jsonName, fieldName, canary, used);
        }
        if (type.isPrimitive() || isScalar(type)) {
            return new FieldValue(defaultScalar(type, false), false);
        }
        if (Collection.class.isAssignableFrom(type)) {
            return new FieldValue(new ArrayList<>(), false);
        }
        if (type.isArray()) {
            return new FieldValue(java.lang.reflect.Array.newInstance(type.getComponentType(), 0), false);
        }
        if (Map.class.isAssignableFrom(type) || JsonNode.class.isAssignableFrom(type)
                || Optional.class == type) {
            return new FieldValue(null, false);
        }
        if (depth >= MAX_DEPTH || isUnsupportedNested(type)) {
            return new FieldValue(null, false);
        }
        return buildObject(type, canary, used, depth);
    }

    private FieldValue buildObject(Class<?> type, String canary, Set<String> used, int depth) {
        Map<String, Object> payload = new LinkedHashMap<>();
        boolean usedCanary = false;

        for (Field field : instanceFields(type)) {
            if (field.isAnnotationPresent(JsonIgnore.class)) {
                continue;
            }
            String jsonName = jsonName(field);
            Object value;
            if (isServerControlled(field.getName())) {
                value = defaultScalar(field.getType(), true);
            } else {
                FieldValue fieldValue = buildValue(
                        field.getType(), jsonName, field.getName(), canary, used, depth + 1);
                value = fieldValue.value();
                usedCanary |= fieldValue.usedCanary();
            }
            payload.put(jsonName, value);
        }
        return new FieldValue(payload, usedCanary);
    }

    private static FieldValue stringValue(
            String jsonName, String fieldName, String canary, Set<String> used) {
        String lower = normalize(fieldName);
        if (lower.contains("email") || lower.contains("mail")) {
            used.add(canary);
            return new FieldValue(canary + "@example.test", true);
        }
        if (lower.contains("url") || lower.contains("uri") || lower.contains("link") || lower.contains("website")) {
            used.add(canary);
            return new FieldValue("https://example.test/" + canary, true);
        }
        if (lower.contains("currency")) {
            return new FieldValue("USD", false);
        }
        if (lower.contains("country")) {
            return new FieldValue("US", false);
        }
        if (lower.contains("locale") || lower.equals("lang") || lower.contains("language")) {
            return new FieldValue("en", false);
        }
        if (lower.contains("phone") || lower.contains("mobile")) {
            return new FieldValue("+15555550100", false);
        }
        used.add(canary);
        return new FieldValue(canary, true);
    }

    private static boolean isServerControlled(String fieldName) {
        String lower = fieldName.toLowerCase(Locale.ROOT);
        return fieldName.equals("id")
                || fieldName.endsWith("Id")
                || fieldName.endsWith("ID")
                || fieldName.endsWith("_id")
                || Set.of("ownerid", "userid", "accountid", "customerid", "tenantid",
                        "createdby", "updatedby", "status", "state", "role", "type", "kind",
                        "createdat", "updatedat", "deleted", "version").contains(lower);
    }

    private static Object defaultScalar(Class<?> type, boolean serverControlled) {
        if (type == String.class || type == CharSequence.class) {
            return null;
        }
        if (type == int.class || type == Integer.class) {
            return 1;
        }
        if (type == long.class || type == Long.class) {
            return 1L;
        }
        if (type == short.class || type == Short.class) {
            return (short) 1;
        }
        if (type == byte.class || type == Byte.class) {
            return (byte) 1;
        }
        if (type == double.class || type == Double.class) {
            return 1.0d;
        }
        if (type == float.class || type == Float.class) {
            return 1.0f;
        }
        if (type == BigDecimal.class) {
            return BigDecimal.ONE;
        }
        if (type == BigInteger.class) {
            return BigInteger.ONE;
        }
        if (type == Number.class) {
            return 1;
        }
        if (type == boolean.class || type == Boolean.class) {
            return !serverControlled;
        }
        if (type == char.class || type == Character.class) {
            return 'A';
        }
        if (type.isEnum()) {
            Object[] constants = type.getEnumConstants();
            return constants.length == 0 ? null : constants[0];
        }
        if (type == UUID.class) {
            return UUID.randomUUID().toString();
        }
        if (type == LocalDate.class) {
            return LocalDate.now().toString();
        }
        if (type == LocalDateTime.class) {
            return LocalDateTime.now().toString();
        }
        if (type == Instant.class) {
            return Instant.now().toString();
        }
        if (type == OffsetDateTime.class) {
            return OffsetDateTime.now().toString();
        }
        if (type == ZonedDateTime.class) {
            return ZonedDateTime.now().toString();
        }
        return null;
    }

    private static boolean isScalar(Class<?> type) {
        return type == Integer.class || type == Long.class || type == Short.class || type == Byte.class
                || type == Double.class || type == Float.class || type == BigDecimal.class
                || type == BigInteger.class || type == Number.class
                || type == Boolean.class || type == Character.class || type == CharSequence.class
                || type.isEnum() || type == UUID.class || type == LocalDate.class
                || type == LocalDateTime.class || type == Instant.class
                || type == OffsetDateTime.class || type == ZonedDateTime.class;
    }

    private static boolean isUnsupportedRoot(Class<?> type) {
        return type.isInterface() || Modifier.isAbstract(type.getModifiers())
                || Collection.class.isAssignableFrom(type) || type.isArray()
                || type.getName().startsWith("java.");
    }

    private static boolean isUnsupportedNested(Class<?> type) {
        return type.isInterface() || Modifier.isAbstract(type.getModifiers())
                || type.getName().startsWith("java.");
    }

    private static List<Field> instanceFields(Class<?> type) {
        List<Field> fields = new ArrayList<>();
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            for (Field field : current.getDeclaredFields()) {
                int modifiers = field.getModifiers();
                if (Modifier.isStatic(modifiers) || Modifier.isTransient(modifiers) || field.isSynthetic()) {
                    continue;
                }
                fields.add(field);
            }
        }
        return fields;
    }

    private static String jsonName(Field field) {
        JsonProperty annotation = field.getAnnotation(JsonProperty.class);
        if (annotation != null && !annotation.value().isBlank()) {
            return annotation.value();
        }
        return field.getName();
    }

    private static String normalize(String fieldName) {
        return fieldName.replace("_", "").toLowerCase(Locale.ROOT);
    }

    private record FieldValue(Object value, boolean usedCanary) {
    }

    /** A generated synthetic payload and the canary values it contains. */
    public record GeneratedPayload(Object payload, Set<String> canaryValues) {
        public GeneratedPayload {
            Objects.requireNonNull(payload, "payload");
            canaryValues = Set.copyOf(canaryValues);
        }
    }

    /** Raised when a body type is not a simple DTO ownercheck can safely synthesize. */
    public static final class PayloadGenerationException extends RuntimeException {
        public PayloadGenerationException(String message) {
            super(message);
        }
    }
}
