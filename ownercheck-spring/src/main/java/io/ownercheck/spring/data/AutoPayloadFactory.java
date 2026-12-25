package io.ownercheck.spring.data;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonNaming;

import java.lang.annotation.Annotation;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.GenericArrayType;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Parameter;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.lang.reflect.WildcardType;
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
import java.util.LinkedHashSet;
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
 * fields ({@code id}, {@code ownerId}, {@code status}, ...) empty unless validation
 * requires them. Common {@code jakarta.validation} / {@code javax.validation} constraints,
 * Jackson naming annotations, getters, and constructor-based request shapes are honored
 * when they can be determined safely; unsupported shapes fail with a clear reason so the
 * endpoint is reported as {@code UNVERIFIED} instead of being guessed at.</p>
 */
public final class AutoPayloadFactory {

    private static final int MAX_DEPTH = 3;
    private static final int MAX_SYNTHESIZED_ITEMS = 100;
    private static final int MIN_TRUNCATED_CANARY_LENGTH = 8;
    private static final String EMAIL_DOMAIN = "@example.test";
    private static final String URL_PREFIX = "https://example.test/";

    /** Generates a payload for {@code bodyType}; fails if no field can carry the canary. */
    public GeneratedPayload generate(Class<?> bodyType, String canary) {
        Objects.requireNonNull(bodyType, "bodyType");
        Objects.requireNonNull(canary, "canary");
        if (canary.isBlank()) {
            throw new IllegalArgumentException("canary must not be blank");
        }

        Set<String> used = new LinkedHashSet<>();
        FieldValue root = buildTopLevel(bodyType, canary, used);
        if (!root.usedCanary() && looksLikeBuilder(bodyType)) {
            root = buildFromBuilder(bodyType, canary, used);
        }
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
        if (isUnsupportedRoot(bodyType) && !looksLikeBuilder(bodyType)) {
            throw new PayloadGenerationException(
                    "Unsupported request body type " + bodyType.getSimpleName()
                            + "; provide an explicit .seed(...) payload or @OwnerSeed method");
        }
        if (isScalar(bodyType)) {
            return new FieldValue(defaultScalar(bodyType, false), false);
        }
        try {
            return buildObject(bodyType, canary, used, 0);
        } catch (PayloadGenerationException e) {
            if (looksLikeBuilder(bodyType)) {
                return buildFromBuilder(bodyType, canary, used);
            }
            throw e;
        }
    }

    private FieldValue buildValue(Property property, String canary, Set<String> used, int depth) {
        Class<?> type = property.rawType();
        Constraints constraints = property.constraints();
        if (type == String.class || type == CharSequence.class) {
            return stringValue(property, canary, used);
        }
        if (type.isPrimitive() || isScalar(type)) {
            return new FieldValue(scalarValue(property), false);
        }
        if (Collection.class.isAssignableFrom(type)) {
            return collectionValue(property, canary, used, depth);
        }
        if (type.isArray()) {
            return arrayValue(property, canary, used, depth);
        }
        if (Map.class.isAssignableFrom(type)) {
            if (!constraints.required()) {
                return new FieldValue(null, false);
            }
            if (constraints.sizeMin() > 0) {
                throw constraintFailure(property, "non-empty Map values are not synthesized");
            }
            return new FieldValue(new LinkedHashMap<>(), false);
        }
        if (JsonNode.class.isAssignableFrom(type)) {
            if (!constraints.required()) {
                return new FieldValue(null, false);
            }
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("name", canary);
            used.add(canary);
            return new FieldValue(node, true);
        }
        if (Optional.class == type) {
            if (!constraints.required()) {
                return new FieldValue(null, false);
            }
            throw constraintFailure(property, "required Optional values are not synthesized");
        }
        if (depth >= MAX_DEPTH || isUnsupportedNested(type)) {
            if (constraints.required()) {
                throw constraintFailure(property, "nested type " + type.getSimpleName() + " is not supported");
            }
            return new FieldValue(null, false);
        }
        return buildObject(type, canary, used, depth);
    }

    private static boolean looksLikeBuilder(Class<?> type) {
        try {
            type.getMethod("builder");
            return true;
        } catch (NoSuchMethodException ignored) {
            try {
                type.getMethod("newBuilder");
                return true;
            } catch (NoSuchMethodException ignoredAgain) {
                return false;
            }
        }
    }

    private FieldValue buildFromBuilder(Class<?> bodyType, String canary, Set<String> used) {
        try {
            Method factory;
            try {
                factory = bodyType.getMethod("builder");
            } catch (NoSuchMethodException e) {
                factory = bodyType.getMethod("newBuilder");
            }
            Class<?> builderType = factory.getReturnType();
            Map<String, Object> payload = new LinkedHashMap<>();
            boolean usedCanary = false;
            for (Method method : builderType.getMethods()) {
                if (method.getParameterCount() != 1 || method.getReturnType() != builderType) {
                    continue;
                }
                String name = method.getName();
                Property property = new Property(
                        name, name, method.getParameterTypes()[0], method.getGenericParameterTypes()[0],
                        List.of(method), Constraints.NONE, isServerControlledName(name));
                FieldValue value = buildValue(property, canary, used, 1);
                payload.put(name, value.value());
                usedCanary |= value.usedCanary();
            }
            if (!usedCanary) {
                payload.put("name", canary);
                used.add(canary);
                usedCanary = true;
            }
            return new FieldValue(payload, usedCanary);
        } catch (ReflectiveOperationException e) {
            throw new PayloadGenerationException(
                    "Could not read builder metadata for " + bodyType.getName() + ": " + e.getMessage());
        }
    }

    private static boolean isServerControlledName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.equals("id") || lower.endsWith("id") || lower.equals("status")
                || lower.equals("role") || lower.contains("created") || lower.contains("updated");
    }

    private FieldValue buildObject(Class<?> type, String canary, Set<String> used, int depth) {
        Map<String, Object> payload = new LinkedHashMap<>();
        boolean usedCanary = false;

        for (Property property : propertiesOf(type)) {
            Object value;
            if (property.serverControlled() && !property.constraints().required()) {
                value = emptyServerControlledValue(property.rawType());
            } else {
                FieldValue fieldValue = buildValue(property, canary, used, depth + 1);
                value = fieldValue.value();
                usedCanary |= fieldValue.usedCanary();
            }
            payload.put(property.jsonName(), value);
        }
        return new FieldValue(payload, usedCanary);
    }

    private FieldValue stringValue(Property property, String canary, Set<String> used) {
        Constraints constraints = property.constraints();
        String lower = normalize(property.rawName());
        boolean email = constraints.email() || lower.contains("email") || lower.contains("mail");
        if (email) {
            return emailValue(property, canary, used);
        }
        if (lower.contains("url") || lower.contains("uri") || lower.contains("link") || lower.contains("website")) {
            return urlValue(property, canary, used);
        }
        if (lower.contains("currency")) {
            return new FieldValue(fitFixed("USD", property), false);
        }
        if (lower.contains("country")) {
            return new FieldValue(fitFixed("US", property), false);
        }
        if (lower.contains("locale") || lower.equals("lang") || lower.contains("language")) {
            return new FieldValue(fitFixed("en", property), false);
        }
        if (lower.contains("phone") || lower.contains("mobile") || lower.contains("telephone")) {
            return new FieldValue(fitFixed(phoneDefault(property), property), false);
        }
        String token = fitCanaryToken(canary, constraints.sizeMax(), property);
        if (token.length() < constraints.sizeMin()) {
            if (constraints.sizeMin() > constraints.sizeMax()) {
                throw constraintFailure(property, "cannot fit a value within @Size bounds");
            }
            token = token + "x".repeat(constraints.sizeMin() - token.length());
        }
        used.add(token);
        return new FieldValue(token, true);
    }

    private FieldValue emailValue(Property property, String canary, Set<String> used) {
        Constraints constraints = property.constraints();
        if (constraints.sizeMax() < EMAIL_DOMAIN.length() + 1) {
            throw constraintFailure(property,
                    "cannot fit an @Email value within @Size(max=" + constraints.sizeMax() + ")");
        }
        String token = fitCanaryToken(canary, constraints.sizeMax() - EMAIL_DOMAIN.length(), property);
        String value = token + EMAIL_DOMAIN;
        if (value.length() < constraints.sizeMin()) {
            if (constraints.sizeMin() > constraints.sizeMax()) {
                throw constraintFailure(property, "cannot fit an @Email value within @Size bounds");
            }
            value = token + "x".repeat(constraints.sizeMin() - value.length()) + EMAIL_DOMAIN;
        }
        used.add(token);
        return new FieldValue(value, true);
    }

    private FieldValue urlValue(Property property, String canary, Set<String> used) {
        Constraints constraints = property.constraints();
        if (constraints.sizeMax() <= URL_PREFIX.length()) {
            throw constraintFailure(property,
                    "cannot fit a URL value within @Size(max=" + constraints.sizeMax() + ")");
        }
        String token = fitCanaryToken(canary, constraints.sizeMax() - URL_PREFIX.length(), property);
        String value = URL_PREFIX + token;
        if (value.length() < constraints.sizeMin()) {
            if (constraints.sizeMin() > constraints.sizeMax()) {
                throw constraintFailure(property, "cannot fit a URL value within @Size bounds");
            }
            value = URL_PREFIX + token + "x".repeat(constraints.sizeMin() - value.length());
        }
        used.add(token);
        return new FieldValue(value, true);
    }

    private static String fitCanaryToken(String canary, int maxLength, Property property) {
        if (maxLength < 1) {
            throw constraintFailure(property, "cannot fit a non-blank value within @Size(max=" + maxLength + ")");
        }
        if (canary.length() <= maxLength) {
            return canary;
        }
        if (maxLength < MIN_TRUNCATED_CANARY_LENGTH) {
            throw constraintFailure(property,
                    "cannot fit a unique canary within @Size(max=" + maxLength + ")");
        }
        // Keep the random suffix of generated canaries so shortened values stay distinct.
        String token = canary.substring(canary.length() - maxLength);
        // Keep emails/URLs usable when the shortened value would start with punctuation.
        int index = 0;
        while (index < token.length() && !Character.isLetterOrDigit(token.charAt(index))) {
            index++;
        }
        if (index > 0) {
            return "c".repeat(index) + token.substring(index);
        }
        return token;
    }

    private static String phoneDefault(Property property) {
        int max = property.constraints().sizeMax();
        if (max < "+15555550100".length()) {
            String digits = "5555550100";
            if (digits.length() > max) {
                return digits.substring(0, Math.max(max, 0));
            }
            return digits;
        }
        return "+15555550100";
    }

    private static String fitFixed(String base, Property property) {
        Constraints constraints = property.constraints();
        if (base.length() > constraints.sizeMax()) {
            throw constraintFailure(property,
                    "value '" + base + "' is longer than @Size(max=" + constraints.sizeMax() + ")");
        }
        if (base.length() < constraints.sizeMin()) {
            String padded = base + "x".repeat(constraints.sizeMin() - base.length());
            if (padded.length() > constraints.sizeMax()) {
                throw constraintFailure(property, "cannot fit value within @Size bounds");
            }
            return padded;
        }
        return base;
    }

    private Object scalarValue(Property property) {
        Class<?> type = property.rawType();
        Constraints constraints = property.constraints();
        Object value;
        if (isNumericType(type)) {
            value = numericValue(property);
        } else {
            value = defaultScalar(type, false);
        }
        if (constraints.required() && value == null) {
            throw constraintFailure(property, "cannot synthesize a non-null value for type " + type.getSimpleName());
        }
        return value;
    }

    private static Object numericValue(Property property) {
        Constraints constraints = property.constraints();
        Class<?> type = property.rawType();
        if (constraints.min() == null && constraints.max() == null) {
            return defaultScalar(type, false);
        }
        long lower = constraints.min() == null ? Long.MIN_VALUE : constraints.min();
        long upper = constraints.max() == null ? Long.MAX_VALUE : constraints.max();
        long value = 1L;
        if (value < lower) {
            value = lower;
        }
        if (value > upper) {
            value = upper;
        }
        if (type == byte.class || type == Byte.class) {
            checkRange(property, value, Byte.MIN_VALUE, Byte.MAX_VALUE);
            return (byte) value;
        }
        if (type == short.class || type == Short.class) {
            checkRange(property, value, Short.MIN_VALUE, Short.MAX_VALUE);
            return (short) value;
        }
        if (type == int.class || type == Integer.class) {
            checkRange(property, value, Integer.MIN_VALUE, Integer.MAX_VALUE);
            return (int) value;
        }
        if (type == long.class || type == Long.class) {
            return value;
        }
        if (type == double.class || type == Double.class) {
            return (double) value;
        }
        if (type == float.class || type == Float.class) {
            return (float) value;
        }
        if (type == BigDecimal.class) {
            return BigDecimal.valueOf(value);
        }
        if (type == BigInteger.class) {
            return BigInteger.valueOf(value);
        }
        if (type == Number.class) {
            return value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE ? (int) value : value;
        }
        throw constraintFailure(property, "numeric constraints are not supported for type " + type.getSimpleName());
    }

    private static void checkRange(Property property, long value, long min, long max) {
        if (value < min || value > max) {
            throw constraintFailure(property,
                    "computed value " + value + " does not fit in " + property.rawType().getSimpleName());
        }
    }

    private FieldValue collectionValue(Property property, String canary, Set<String> used, int depth) {
        Constraints constraints = property.constraints();
        if (constraints.sizeMin() > constraints.sizeMax()) {
            throw constraintFailure(property, "cannot satisfy @Size bounds min="
                    + constraints.sizeMin() + ", max=" + constraints.sizeMax());
        }
        if (constraints.sizeMin() == 0) {
            return new FieldValue(new ArrayList<>(), false);
        }
        if (constraints.sizeMin() > MAX_SYNTHESIZED_ITEMS) {
            throw constraintFailure(property,
                    "required collection size " + constraints.sizeMin() + " exceeds synthesis limit "
                            + MAX_SYNTHESIZED_ITEMS);
        }
        Type elementType = typeArgument(property.genericType(), 0);
        Class<?> elementClass = rawClass(elementType);
        if (elementClass == null) {
            throw constraintFailure(property, "collection element type is not available for @Size/@NotEmpty synthesis");
        }
        Property element = new Property(
                "item", "item", elementClass, elementType, List.of(), Constraints.NONE, false);
        List<Object> result = new ArrayList<>();
        boolean usedCanary = false;
        for (int i = 0; i < constraints.sizeMin(); i++) {
            FieldValue elementValue = buildValue(element, canary, used, depth + 1);
            result.add(elementValue.value());
            usedCanary |= elementValue.usedCanary();
        }
        return new FieldValue(result, usedCanary);
    }

    private FieldValue arrayValue(Property property, String canary, Set<String> used, int depth) {
        Constraints constraints = property.constraints();
        if (constraints.sizeMin() > constraints.sizeMax()) {
            throw constraintFailure(property, "cannot satisfy @Size bounds min="
                    + constraints.sizeMin() + ", max=" + constraints.sizeMax());
        }
        Class<?> component = property.rawType().getComponentType();
        if (constraints.sizeMin() == 0) {
            return new FieldValue(Array.newInstance(component, 0), false);
        }
        if (constraints.sizeMin() > MAX_SYNTHESIZED_ITEMS) {
            throw constraintFailure(property,
                    "required array size " + constraints.sizeMin() + " exceeds synthesis limit "
                            + MAX_SYNTHESIZED_ITEMS);
        }
        Property element = new Property(
                "item", "item", component, component, List.of(), Constraints.NONE, false);
        Object array = Array.newInstance(component, constraints.sizeMin());
        boolean usedCanary = false;
        for (int i = 0; i < constraints.sizeMin(); i++) {
            FieldValue elementValue = buildValue(element, canary, used, depth + 1);
            Array.set(array, i, elementValue.value());
            usedCanary |= elementValue.usedCanary();
        }
        return new FieldValue(array, usedCanary);
    }

    private List<Property> propertiesOf(Class<?> type) {
        NamingStyle naming = namingFor(type);
        List<Property> properties = new ArrayList<>();
        Map<String, Integer> indexByJsonName = new LinkedHashMap<>();
        List<Field> fields = instanceFields(type);
        Map<String, Method> getters = gettersOf(type);
        Map<String, RecordComponent> recordComponents = recordComponentsOf(type);

        for (Field field : fields) {
            Method getter = getters.remove(field.getName());
            if (field.isAnnotationPresent(JsonIgnore.class)
                    || (getter != null && getter.isAnnotationPresent(JsonIgnore.class))) {
                continue;
            }
            String explicit = explicitJsonName(field);
            if (explicit == null && getter != null) {
                explicit = explicitJsonName(getter);
            }
            String jsonName = explicit != null ? explicit : naming.apply(field.getName());
            List<AnnotatedElement> sources = new ArrayList<>();
            sources.add(field);
            RecordComponent recordComponent = recordComponents.get(field.getName());
            if (recordComponent != null) {
                sources.add(recordComponent);
            }
            if (getter != null) {
                sources.add(getter);
            }
            Property property = new Property(
                    jsonName,
                    field.getName(),
                    field.getType(),
                    field.getGenericType(),
                    List.copyOf(sources),
                    constraintsOf(sources, jsonName),
                    isServerControlled(field.getName()) || isServerControlled(jsonName));
            addProperty(properties, indexByJsonName, property, type);
        }

        for (Map.Entry<String, Method> entry : getters.entrySet()) {
            Method getter = entry.getValue();
            if (getter.isAnnotationPresent(JsonIgnore.class)) {
                continue;
            }
            String explicit = explicitJsonName(getter);
            if (explicit == null && !hasSetter(type, entry.getKey())) {
                continue;
            }
            String jsonName = explicit != null ? explicit : naming.apply(entry.getKey());
            List<AnnotatedElement> sources = List.of(getter);
            Property property = new Property(
                    jsonName,
                    entry.getKey(),
                    getter.getReturnType(),
                    getter.getGenericReturnType(),
                    sources,
                    constraintsOf(sources, jsonName),
                    isServerControlled(entry.getKey()) || isServerControlled(jsonName));
            addProperty(properties, indexByJsonName, property, type);
        }

        Constructor<?> creator = jsonCreatorOf(type);
        if (creator != null) {
            mergeCreatorProperties(properties, indexByJsonName, type, creator, naming);
        } else if (properties.isEmpty() && fields.isEmpty() && !type.isRecord()) {
            List<Constructor<?>> candidates = publicConstructorsWithParameters(type);
            if (candidates.size() == 1) {
                mergeCreatorProperties(properties, indexByJsonName, type, candidates.get(0), naming);
            } else if (candidates.size() > 1) {
                throw new PayloadGenerationException(
                        "Could not choose a constructor for request body type " + type.getName()
                                + ": multiple public constructors; annotate one with @JsonCreator"
                                + " or provide an explicit .seed(...) payload or @OwnerSeed method");
            }
        }
        return properties;
    }

    private void mergeCreatorProperties(
            List<Property> properties,
            Map<String, Integer> indexByJsonName,
            Class<?> type,
            Constructor<?> constructor,
            NamingStyle naming) {
        String[] constructorNames = constructorPropertyNames(constructor);
        Parameter[] parameters = constructor.getParameters();
        for (int i = 0; i < parameters.length; i++) {
            Parameter parameter = parameters[i];
            String explicit = explicitJsonName(parameter);
            String rawName;
            String jsonName;
            if (explicit != null) {
                jsonName = explicit;
                rawName = parameter.isNamePresent() ? parameter.getName() : explicit;
            } else {
                String sourceName = null;
                if (constructorNames != null && i < constructorNames.length
                        && constructorNames[i] != null && !constructorNames[i].isBlank()) {
                    sourceName = constructorNames[i].trim();
                } else if (parameter.isNamePresent()) {
                    sourceName = parameter.getName();
                }
                if (sourceName == null) {
                    throw new PayloadGenerationException(
                            "Could not determine JSON property name for constructor parameter " + i
                                    + " of request body type " + type.getName()
                                    + "; annotate the parameter with @JsonProperty, compile with -parameters,"
                                    + " or provide an explicit .seed(...) payload or @OwnerSeed method");
                }
                rawName = sourceName;
                jsonName = naming.apply(sourceName);
            }
            List<AnnotatedElement> sources = List.of(parameter);
            Integer existingIndex = indexByJsonName.get(jsonName);
            if (existingIndex != null) {
                Property existing = properties.get(existingIndex);
                List<AnnotatedElement> mergedSources = new ArrayList<>(existing.sources());
                mergedSources.add(parameter);
                Property merged = new Property(
                        jsonName,
                        existing.rawName(),
                        parameter.getType(),
                        parameter.getParameterizedType(),
                        List.copyOf(mergedSources),
                        constraintsOf(mergedSources, jsonName),
                        existing.serverControlled()
                                || isServerControlled(rawName)
                                || isServerControlled(jsonName));
                properties.set(existingIndex, merged);
            } else {
                Property property = new Property(
                        jsonName,
                        rawName,
                        parameter.getType(),
                        parameter.getParameterizedType(),
                        sources,
                        constraintsOf(sources, jsonName),
                        isServerControlled(rawName) || isServerControlled(jsonName));
                addProperty(properties, indexByJsonName, property, type);
            }
        }
    }

    private static void addProperty(
            List<Property> properties, Map<String, Integer> indexByJsonName, Property property, Class<?> type) {
        if (indexByJsonName.containsKey(property.jsonName())) {
            throw new PayloadGenerationException(
                    "Duplicate JSON property name '" + property.jsonName() + "' on request body type "
                            + type.getName());
        }
        indexByJsonName.put(property.jsonName(), properties.size());
        properties.add(property);
    }

    private static Constraints constraintsOf(List<AnnotatedElement> sources, String jsonName) {
        boolean required = false;
        boolean email = false;
        int sizeMin = 0;
        int sizeMax = Integer.MAX_VALUE;
        Long min = null;
        Long max = null;

        for (AnnotatedElement source : sources) {
            JsonProperty jsonProperty = source.getAnnotation(JsonProperty.class);
            if (jsonProperty != null && jsonProperty.required()) {
                required = true;
            }
            for (Annotation annotation : source.getDeclaredAnnotations()) {
                String annotationType = annotation.annotationType().getName();
                String simple = constraintSimpleName(annotationType);
                if (simple == null) {
                    continue;
                }
                switch (simple) {
                    case "NotNull" -> required = true;
                    case "NotBlank" -> required = true;
                    case "NotEmpty" -> {
                        required = true;
                        sizeMin = Math.max(sizeMin, 1);
                    }
                    case "Size" -> {
                        sizeMin = Math.max(sizeMin, intAttribute(annotation, "min", 0));
                        sizeMax = Math.min(sizeMax, intAttribute(annotation, "max", Integer.MAX_VALUE));
                    }
                    case "Min" -> {
                        long value = longAttribute(annotation, "value", 0L);
                        min = min == null ? value : Math.max(min, value);
                    }
                    case "Max" -> {
                        long value = longAttribute(annotation, "value", 0L);
                        max = max == null ? value : Math.min(max, value);
                    }
                    case "Positive" -> min = min == null ? 1L : Math.max(min, 1L);
                    case "PositiveOrZero" -> min = min == null ? 0L : Math.max(min, 0L);
                    case "Negative" -> max = max == null ? -1L : Math.min(max, -1L);
                    case "NegativeOrZero" -> max = max == null ? 0L : Math.min(max, 0L);
                    case "Email" -> email = true;
                    default -> {
                    }
                }
            }
        }
        if (sizeMin > sizeMax) {
            throw new PayloadGenerationException(
                    "Unsatisfiable @Size constraints on JSON property '" + jsonName
                            + "': min=" + sizeMin + " exceeds max=" + sizeMax);
        }
        if (min != null && max != null && min > max) {
            throw new PayloadGenerationException(
                    "Unsatisfiable numeric constraints on JSON property '" + jsonName
                            + "': minimum " + min + " exceeds maximum " + max);
        }
        return new Constraints(required, sizeMin, sizeMax, email, min, max);
    }

    private static String constraintSimpleName(String annotationType) {
        if (annotationType.startsWith("jakarta.validation.constraints.")
                || annotationType.startsWith("javax.validation.constraints.")) {
            return annotationType.substring(annotationType.lastIndexOf('.') + 1);
        }
        return null;
    }

    private static int intAttribute(Annotation annotation, String name, int fallback) {
        try {
            Object value = annotation.annotationType().getMethod(name).invoke(annotation);
            return value instanceof Number number ? number.intValue() : fallback;
        } catch (ReflectiveOperationException e) {
            return fallback;
        }
    }

    private static long longAttribute(Annotation annotation, String name, long fallback) {
        try {
            Object value = annotation.annotationType().getMethod(name).invoke(annotation);
            return value instanceof Number number ? number.longValue() : fallback;
        } catch (ReflectiveOperationException e) {
            return fallback;
        }
    }

    private static String[] constructorPropertyNames(Constructor<?> constructor) {
        for (Annotation annotation : constructor.getDeclaredAnnotations()) {
            if (!annotation.annotationType().getName().equals("java.beans.ConstructorProperties")) {
                continue;
            }
            try {
                Object value = annotation.annotationType().getMethod("value").invoke(annotation);
                if (value instanceof String[] names) {
                    return names;
                }
            } catch (ReflectiveOperationException ignored) {
                return null;
            }
        }
        return null;
    }

    private static Constructor<?> jsonCreatorOf(Class<?> type) {
        Constructor<?> creator = null;
        for (Constructor<?> constructor : type.getDeclaredConstructors()) {
            if (!constructor.isAnnotationPresent(JsonCreator.class)) {
                continue;
            }
            if (creator != null) {
                throw new PayloadGenerationException(
                        "Could not choose a @JsonCreator constructor for request body type " + type.getName()
                                + ": multiple constructors are annotated with @JsonCreator");
            }
            creator = constructor;
        }
        return creator;
    }

    private static List<Constructor<?>> publicConstructorsWithParameters(Class<?> type) {
        List<Constructor<?>> constructors = new ArrayList<>();
        for (Constructor<?> constructor : type.getConstructors()) {
            if (!constructor.isSynthetic() && constructor.getParameterCount() > 0) {
                constructors.add(constructor);
            }
        }
        return constructors;
    }

    private static Map<String, RecordComponent> recordComponentsOf(Class<?> type) {
        Map<String, RecordComponent> components = new LinkedHashMap<>();
        if (type.isRecord()) {
            for (RecordComponent component : type.getRecordComponents()) {
                components.put(component.getName(), component);
            }
        }
        return components;
    }

    private static Map<String, Method> gettersOf(Class<?> type) {
        Map<String, Method> getters = new LinkedHashMap<>();
        for (Method method : type.getMethods()) {
            if (method.getDeclaringClass() == Object.class
                    || Modifier.isStatic(method.getModifiers())
                    || method.isBridge()
                    || method.isSynthetic()
                    || method.getParameterCount() != 0) {
                continue;
            }
            String property = getterPropertyName(method);
            if (property != null) {
                getters.putIfAbsent(property, method);
            }
        }
        return getters;
    }

    private static String getterPropertyName(Method method) {
        String name = method.getName();
        if (name.startsWith("get") && name.length() > 3 && method.getReturnType() != void.class) {
            return decapitalize(name.substring(3));
        }
        if (name.startsWith("is") && name.length() > 2
                && (method.getReturnType() == boolean.class || method.getReturnType() == Boolean.class)) {
            return decapitalize(name.substring(2));
        }
        return null;
    }

    private static boolean hasSetter(Class<?> type, String propertyName) {
        if (propertyName == null || propertyName.isEmpty()) {
            return false;
        }
        String expected = "set" + Character.toUpperCase(propertyName.charAt(0)) + propertyName.substring(1);
        for (Method method : type.getMethods()) {
            if (!Modifier.isStatic(method.getModifiers())
                    && !method.isBridge()
                    && method.getParameterCount() == 1
                    && method.getName().equals(expected)) {
                return true;
            }
        }
        return false;
    }

    private static String decapitalize(String name) {
        if (name.isEmpty()) {
            return name;
        }
        if (name.length() > 1 && Character.isUpperCase(name.charAt(0)) && Character.isUpperCase(name.charAt(1))) {
            return name;
        }
        return Character.toLowerCase(name.charAt(0)) + name.substring(1);
    }

    private static String explicitJsonName(AnnotatedElement element) {
        JsonProperty annotation = element.getAnnotation(JsonProperty.class);
        if (annotation != null && !annotation.value().isBlank()) {
            return annotation.value();
        }
        return null;
    }

    private static NamingStyle namingFor(Class<?> type) {
        JsonNaming annotation = type.getAnnotation(JsonNaming.class);
        if (annotation == null) {
            return NamingStyle.IDENTITY;
        }
        String strategy = annotation.value().getName();
        return switch (strategy) {
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$SnakeCaseStrategy" -> NamingStyle.SNAKE;
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$UpperSnakeCaseStrategy" ->
                    NamingStyle.UPPER_SNAKE;
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$KebabCaseStrategy" -> NamingStyle.KEBAB;
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$LowerDotCaseStrategy" -> NamingStyle.LOWER_DOT;
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$LowerCaseStrategy" -> NamingStyle.LOWER;
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$UpperCamelCaseStrategy" ->
                    NamingStyle.UPPER_CAMEL;
            case "com.fasterxml.jackson.databind.PropertyNamingStrategies$LowerCamelCaseStrategy" ->
                    NamingStyle.LOWER_CAMEL;
            default -> throw new PayloadGenerationException(
                    "Unsupported @JsonNaming strategy " + strategy + " on request body type " + type.getName()
                            + "; use a standard Jackson naming strategy or provide an explicit .seed(...) payload"
                            + " or @OwnerSeed method");
        };
    }

    private static Type typeArgument(Type genericType, int index) {
        if (genericType instanceof ParameterizedType parameterized) {
            Type[] arguments = parameterized.getActualTypeArguments();
            if (index < arguments.length) {
                return arguments[index];
            }
        }
        return null;
    }

    private static Class<?> rawClass(Type type) {
        if (type instanceof Class<?> clazz) {
            return clazz;
        }
        if (type instanceof ParameterizedType parameterized && parameterized.getRawType() instanceof Class<?> clazz) {
            return clazz;
        }
        if (type instanceof WildcardType wildcard && wildcard.getUpperBounds().length > 0) {
            return rawClass(wildcard.getUpperBounds()[0]);
        }
        if (type instanceof GenericArrayType arrayType) {
            Class<?> component = rawClass(arrayType.getGenericComponentType());
            return component == null ? null : Array.newInstance(component, 0).getClass();
        }
        return null;
    }

    /**
     * Optional server-controlled fields stay empty so a create request cannot overwrite
     * an existing row by sending a guessed id such as {@code 1}.
     */
    private static Object emptyServerControlledValue(Class<?> type) {
        if (type.isPrimitive() || type == boolean.class || type == Boolean.class) {
            return defaultScalar(type, true);
        }
        return null;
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

    private static boolean isNumericType(Class<?> type) {
        return type == int.class || type == Integer.class
                || type == long.class || type == Long.class
                || type == short.class || type == Short.class
                || type == byte.class || type == Byte.class
                || type == double.class || type == Double.class
                || type == float.class || type == Float.class
                || type == BigDecimal.class || type == BigInteger.class
                || type == Number.class;
    }

    private static boolean isScalar(Class<?> type) {
        return Integer.class == type || Long.class == type || Short.class == type || Byte.class == type
                || Double.class == type || Float.class == type || BigDecimal.class == type
                || BigInteger.class == type || Number.class == type
                || Boolean.class == type || Character.class == type || CharSequence.class == type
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
        Set<String> seenNames = new LinkedHashSet<>();
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            for (Field field : current.getDeclaredFields()) {
                int modifiers = field.getModifiers();
                if (Modifier.isStatic(modifiers) || Modifier.isTransient(modifiers) || field.isSynthetic()) {
                    continue;
                }
                if (seenNames.add(field.getName())) {
                    fields.add(field);
                }
            }
        }
        return fields;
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

    private static String normalize(String fieldName) {
        return fieldName.replace("_", "").toLowerCase(Locale.ROOT);
    }

    private static PayloadGenerationException constraintFailure(Property property, String reason) {
        return new PayloadGenerationException(
                "Could not synthesize JSON property '" + property.jsonName() + "': " + reason
                        + "; provide an explicit .seed(...) payload or @OwnerSeed method");
    }

    private static String separateWords(String name, char separator) {
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char current = name.charAt(i);
            if (current == '_' || current == '-' || current == '.') {
                if (result.length() > 0 && result.charAt(result.length() - 1) != separator) {
                    result.append(separator);
                }
                continue;
            }
            if (Character.isUpperCase(current)) {
                if (result.length() > 0 && i > 0) {
                    char previous = name.charAt(i - 1);
                    if ((Character.isLowerCase(previous) || Character.isDigit(previous))
                            && result.charAt(result.length() - 1) != separator) {
                        result.append(separator);
                    }
                }
                result.append(Character.toLowerCase(current));
            } else {
                result.append(current);
            }
        }
        return result.toString();
    }

    private enum NamingStyle {
        IDENTITY {
            @Override
            String apply(String name) {
                return name;
            }
        },
        SNAKE {
            @Override
            String apply(String name) {
                return separateWords(name, '_');
            }
        },
        UPPER_SNAKE {
            @Override
            String apply(String name) {
                return separateWords(name, '_').toUpperCase(Locale.ROOT);
            }
        },
        KEBAB {
            @Override
            String apply(String name) {
                return separateWords(name, '-');
            }
        },
        LOWER_DOT {
            @Override
            String apply(String name) {
                return separateWords(name, '.');
            }
        },
        LOWER {
            @Override
            String apply(String name) {
                return name.toLowerCase(Locale.ROOT);
            }
        },
        UPPER_CAMEL {
            @Override
            String apply(String name) {
                if (name.isEmpty()) {
                    return name;
                }
                return Character.toUpperCase(name.charAt(0)) + name.substring(1);
            }
        },
        LOWER_CAMEL {
            @Override
            String apply(String name) {
                if (name.isEmpty()) {
                    return name;
                }
                return Character.toLowerCase(name.charAt(0)) + name.substring(1);
            }
        };

        abstract String apply(String name);
    }

    private record Constraints(
            boolean required,
            int sizeMin,
            int sizeMax,
            boolean email,
            Long min,
            Long max) {
        static final Constraints NONE = new Constraints(false, 0, Integer.MAX_VALUE, false, null, null);
    }

    private record Property(
            String jsonName,
            String rawName,
            Class<?> rawType,
            Type genericType,
            List<AnnotatedElement> sources,
            Constraints constraints,
            boolean serverControlled) {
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
