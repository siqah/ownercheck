package io.ownercheck.spring.data;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.discovery.QueryParameter;
import io.ownercheck.spring.identity.IdentityProvider;
import io.ownercheck.spring.support.Canaries;
import io.ownercheck.spring.support.JsonPaths;
import io.ownercheck.spring.support.MockMvcRequests;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Creates User A's records using the three-tier strategy:
 *
 * <ol>
 *   <li><b>Tier 1</b>: a ready-made {@code SeededResource} (verified by a User A GET
 *       before it is trusted) or an explicit {@code .seed(...)} / {@code @OwnerSeed}
 *       payload recipe for the creating POST.</li>
 *   <li><b>Tier 2</b>: automatic creation through the matching POST endpoint, using a
 *       synthetic payload with a generated canary and an id parsed from the JSON body
 *       ({@code id}) or the {@code Location} header.</li>
 *   <li><b>Tier 3</b>: an honest failure outcome. The engine turns this into an
 *       {@code UNVERIFIED} finding with the exact reason.</li>
 * </ol>
 *
 * <p>Each target gets its own freshly created record, so a DELETE test cannot destroy
 * the record used by a GET test. Nested routes recursively seed their parent resource
 * (for example, the order behind {@code /api/orders/{orderId}/items/{itemId}}).</p>
 */
public final class ThreeTierDataSeeder {

    private static final int MAX_BODY_SNIPPET = 240;

    private final MockMvc mockMvc;
    private final ObjectMapper objectMapper;
    private final SeedRegistry registry;
    private final IdExtractionConfig idExtraction;
    private final DirectSeedVerifier directSeedVerifier;
    private final String userAId;
    private final IdentityProvider userA;
    private final AutoPayloadFactory payloadFactory;

    public ThreeTierDataSeeder(
            MockMvc mockMvc,
            ObjectMapper objectMapper,
            SeedRegistry registry,
            IdExtractionConfig idExtraction,
            String userAId,
            IdentityProvider userA) {
        this.mockMvc = Objects.requireNonNull(mockMvc, "mockMvc");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.registry = Objects.requireNonNull(registry, "registry");
        this.idExtraction = Objects.requireNonNull(idExtraction, "idExtraction");
        if (userAId == null || userAId.isBlank()) {
            throw new IllegalArgumentException("userAId must not be blank");
        }
        this.userAId = userAId;
        this.userA = Objects.requireNonNull(userA, "userA");
        this.directSeedVerifier = new DirectSeedVerifier(mockMvc, userA);
        this.payloadFactory = new AutoPayloadFactory();
    }

    /** Attempts to produce a seed for one target endpoint. */
    public SeedOutcome seed(DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints) {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(allEndpoints, "allEndpoints");
        return seedInternal(target, allEndpoints, new LinkedHashSet<>());
    }

    private SeedOutcome seedInternal(
            DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints, Set<String> visiting) {
        String targetKey = target.key();
        if (!visiting.add(targetKey)) {
            return SeedOutcome.failed("Seed resolution cycle detected at " + targetKey);
        }
        try {
            SeedOutcome direct = tryDirectSeed(target, allEndpoints);
            if (direct != null) {
                return direct;
            }

            if (target.spec().httpMethod() == HttpMethod.POST && target.isAttackTarget()) {
                SeedOutcome postSeed = seedPostTarget(target, allEndpoints, visiting);
                if (postSeed != null) {
                    return postSeed;
                }
            }

            EndpointSpec spec = target.spec();
            String collectionPath = spec.collectionPath();
            List<DiscoveredEndpoint> creators = creatorsFor(collectionPath, allEndpoints);
            DiscoveredEndpoint creator = creators.isEmpty() ? null : creators.get(0);

            List<String> targetPathVariables = spec.pathVariables();
            int expectedParentCount = Math.max(0, targetPathVariables.size() - 1);
            List<String> collectionPlaceholders = new EndpointSpec(HttpMethod.POST, collectionPath).placeholderNames();
            if (collectionPlaceholders.size() != expectedParentCount) {
                return SeedOutcome.failed(
                        "Cannot map creating path " + collectionPath + " to target " + spec.pathTemplate()
                                + ": expected " + expectedParentCount + " parent path variable(s) but found "
                                + collectionPlaceholders.size());
            }

            Map<String, String> creatorBindings = new LinkedHashMap<>();
            Map<String, String> targetBindings = new LinkedHashMap<>();
            for (int i = 0; i < collectionPlaceholders.size(); i++) {
                String creatorVariable = collectionPlaceholders.get(i);
                DiscoveredEndpoint parentEndpoint = findParentEndpoint(collectionPath, i, allEndpoints);
                if (parentEndpoint == null) {
                    return SeedOutcome.failed(
                            "No audited endpoint matches the parent prefix for '{" + creatorVariable
                                    + "}' in " + collectionPath);
                }
                SeedOutcome parent = seedInternal(parentEndpoint, allEndpoints, visiting);
                if (!parent.isSeeded()) {
                    return SeedOutcome.failed(
                            "Could not seed parent '{" + creatorVariable + "}' via " + parentEndpoint.key()
                                    + ": " + parent.failureReason());
                }
                creatorBindings.put(creatorVariable, parent.resource().resourceId());
                for (Map.Entry<String, String> parentValue : parent.resource().parameterValues().entrySet()) {
                    if (parentValue.getValue() != null && !parentValue.getValue().isBlank()) {
                        creatorBindings.putIfAbsent(parentValue.getKey(), parentValue.getValue());
                    }
                }
                String targetVariable = targetPathVariables.get(i);
                targetBindings.put(targetVariable, parent.resource().resourceId());
                List<String> targetVariables = new ArrayList<>(targetPathVariables);
                targetVariables.addAll(spec.queryParams());
                for (String variable : targetVariables) {
                    String value = parent.resource().parameterValues().get(variable);
                    if (value != null && !value.isBlank()) {
                        targetBindings.putIfAbsent(variable, value);
                    }
                }
            }

            SeedRegistry.SeedRecipe recipe = registry.recipe(HttpMethod.POST, collectionPath).orElse(null);
            String tier1Failure = "no explicit .seed(...) recipe or @OwnerSeed payload for POST " + collectionPath;
            if (recipe != null) {
                CreationAttempt tier1 = createFromRecipe(recipe, collectionPath, creator, creatorBindings, spec);
                if (tier1.success()) {
                    return new SeededOutcomeFactory(target, targetBindings).build(
                            tier1, "Tier 1 (explicit seed: " + recipe.origin() + ")");
                }
                tier1Failure = tier1.failureReason();
            }

            String tier2Failure;
            if (creator == null) {
                tier2Failure = "no POST endpoint found at " + collectionPath;
            } else if (!creator.hasRequestBody()) {
                tier2Failure = "POST " + collectionPath + " has no @RequestBody parameter to synthesize";
            } else {
                AutoAttempt auto = tryAutoCreate(target, creator, collectionPath, creatorBindings, targetBindings);
                if (auto.outcome() != null) {
                    return auto.outcome();
                }
                tier2Failure = auto.failureReason();
            }

            String reason = recipe == null
                    ? "No seed data for " + targetKey + ": " + tier1Failure + "; Tier 2 auto-create failed: " + tier2Failure
                    : "No seed data for " + targetKey + ": Tier 1 explicit seed failed (" + tier1Failure
                    + "); Tier 2 auto-create via POST " + collectionPath + " failed (" + tier2Failure + ")";
            return SeedOutcome.failed(reason);
        } catch (RuntimeException e) {
            String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return SeedOutcome.failed("Unexpected seeding error for " + targetKey + ": " + message);
        } finally {
            visiting.remove(targetKey);
        }
    }

    /**
     * POST targets reuse a User A resource identified by the same path variables.
     * Collection POST creators are not attack targets and never enter this path.
     */
    private SeedOutcome seedPostTarget(
            DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints, Set<String> visiting) {
        DiscoveredEndpoint samePathGet = allEndpoints.stream()
                .filter(endpoint -> endpoint.spec().httpMethod() == HttpMethod.GET)
                .filter(endpoint -> endpoint.spec().pathTemplate().equals(target.spec().pathTemplate()))
                .findFirst()
                .orElse(null);
        DiscoveredEndpoint source = samePathGet;
        if (source == null) {
            source = allEndpoints.stream()
                    .filter(DiscoveredEndpoint::isAttackTarget)
                    .filter(endpoint -> endpoint.spec().httpMethod() == HttpMethod.GET)
                    .filter(endpoint -> target.spec().pathTemplate().startsWith(
                            endpoint.spec().collectionPath() + "/"))
                    .findFirst()
                    .orElse(null);
        }
        if (source == null) {
            return SeedOutcome.failed(
                    "No GET resource endpoint is available to seed POST target " + target.key());
        }
        SeedOutcome seeded = seedInternal(source, allEndpoints, visiting);
        if (!seeded.isSeeded()) {
            return SeedOutcome.failed(
                    "Could not seed POST target " + target.key() + " via " + source.key()
                            + ": " + seeded.failureReason());
        }
        SeededResource resource = seeded.resource();
        SeededResource rebound = new SeededResource(
                target.spec(),
                resource.ownerId(),
                resource.resourceId(),
                resource.canaryValues(),
                resource.parameterValues());
        return SeedOutcome.seeded(rebound, "POST target seeded via " + source.key());
    }

    private SeedOutcome tryDirectSeed(DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints) {
        SeededResource seed = registry.directSeedFor(target.spec()).orElse(null);
        if (seed == null) {
            return null;
        }
        if (seed.canaryValues().isEmpty()) {
            return SeedOutcome.failed(
                    "Tier 1 direct SeededResource for " + target.key()
                            + " has no canary values, so a leak could not be proven");
        }
        Map<String, String> bindings = TestCase.resolveBindings(target.spec(), seed);
        List<String> missing = TestCase.missingParameters(target.spec(), bindings);
        if (!missing.isEmpty()) {
            return SeedOutcome.failed(
                    "Tier 1 direct SeededResource for " + target.key() + " is missing parameter binding(s) " + missing);
        }
        String verificationFailure = directSeedVerifier.verify(seed, target, allEndpoints);
        if (verificationFailure != null) {
            return SeedOutcome.failed(
                    "Tier 1 direct SeededResource for " + target.key()
                            + " failed verification as User A: " + verificationFailure);
        }
        return SeedOutcome.seeded(seed, "Tier 1 (direct @OwnerSeed SeededResource)");
    }

    private List<DiscoveredEndpoint> creatorsFor(String collectionPath, List<DiscoveredEndpoint> allEndpoints) {
        return allEndpoints.stream()
                .filter(endpoint -> endpoint.spec().httpMethod() == HttpMethod.POST)
                .filter(endpoint -> endpoint.spec().pathTemplate().equals(collectionPath))
                .sorted(Comparator.comparing((DiscoveredEndpoint endpoint) -> !endpoint.hasRequestBody()))
                .toList();
    }

    private CreationAttempt createFromRecipe(
            SeedRegistry.SeedRecipe recipe,
            String collectionPath,
            DiscoveredEndpoint creator,
            Map<String, String> creatorBindings,
            EndpointSpec targetSpec) {
        Object payload;
        try {
            payload = recipe.payloadSupplier().get();
        } catch (RuntimeException e) {
            return CreationAttempt.failure(recipe.origin() + " supplier failed: " + messageOf(e));
        }
        if (payload == null) {
            return CreationAttempt.failure(recipe.origin() + " supplier returned null");
        }

        Object effectivePayload = payload;
        if (!creatorBindings.isEmpty()) {
            try {
                JsonNode tree = objectMapper.valueToTree(payload);
                effectivePayload = SeedPayloadBindings.substitute(tree, creatorBindings);
            } catch (IllegalArgumentException e) {
                return CreationAttempt.failure(
                        recipe.origin() + " payload could not be serialized: " + messageOf(e));
            }
        }

        Set<String> canaries = recipe.canaryValues() != null
                ? recipe.canaryValues()
                : Canaries.detectIn(effectivePayload, objectMapper);
        if (canaries.isEmpty()) {
            return CreationAttempt.failure(
                    recipe.origin() + " payload contains no canary marker; include a string containing CANARY "
                            + "(or starting with OC-) or register the recipe with explicit canary values");
        }

        String json;
        try {
            json = objectMapper.writeValueAsString(effectivePayload);
        } catch (Exception e) {
            return CreationAttempt.failure(recipe.origin() + " payload could not be serialized: " + messageOf(e));
        }
        return executeCreate(collectionPath, creator, creatorBindings, json, canaries, targetSpec, false);
    }

    /**
     * Runs Tier 2. Exactly one of {@code outcome} (success) or {@code failureReason}
     * (failure) is populated in the returned value.
     */
    private AutoAttempt tryAutoCreate(
            DiscoveredEndpoint target,
            DiscoveredEndpoint creator,
            String collectionPath,
            Map<String, String> creatorBindings,
            Map<String, String> targetBindings) {
        String json;
        Set<String> canaries;
        try {
            String canary = Canaries.ownerCanary();
            AutoPayloadFactory.GeneratedPayload generated =
                    payloadFactory.generate(creator.requestBodyType(), canary);
            canaries = generated.canaryValues();
            json = objectMapper.writeValueAsString(generated.payload());
        } catch (RuntimeException e) {
            return AutoAttempt.failure(messageOf(e));
        } catch (Exception e) {
            return AutoAttempt.failure("synthetic payload could not be serialized: " + messageOf(e));
        }

        CreationAttempt attempt = executeCreate(
                collectionPath, creator, creatorBindings, json, canaries, target.spec(), true);
        if (!attempt.success()) {
            return AutoAttempt.failure(attempt.failureReason());
        }
        SeedOutcome outcome = new SeededOutcomeFactory(target, targetBindings).build(
                attempt, "Tier 2 (auto-create via POST " + collectionPath + ")");
        return outcome.isSeeded() ? AutoAttempt.success(outcome) : AutoAttempt.failure(outcome.failureReason());
    }

    private CreationAttempt executeCreate(
            String collectionPath,
            DiscoveredEndpoint creator,
            Map<String, String> creatorBindings,
            String jsonBody,
            Set<String> canaries,
            EndpointSpec targetSpec,
            boolean synthesizeQueryDefaults) {
        List<String> pathVariables = new EndpointSpec(HttpMethod.POST, collectionPath).placeholderNames();
        Object[] uriVariables = new Object[pathVariables.size()];
        for (int i = 0; i < pathVariables.size(); i++) {
            String value = creatorBindings.get(pathVariables.get(i));
            if (value == null || value.isBlank()) {
                return CreationAttempt.failure(
                        "No parent binding for '{" + pathVariables.get(i) + "}' in POST " + collectionPath);
            }
            uriVariables[i] = value;
        }

        QueryResolution query = resolveCreatorQuery(
                creator, collectionPath, creatorBindings, synthesizeQueryDefaults);
        if (!query.success()) {
            return CreationAttempt.failure(query.failureReason());
        }
        Map<String, String> queryValues = query.values();

        String resolvedPath = resolvePath(collectionPath, pathVariables, uriVariables);
        String displayPath = withQuery(resolvedPath, queryValues);
        MockHttpServletRequestBuilder request = MockMvcRequestBuilders.request(
                org.springframework.http.HttpMethod.POST, collectionPath, uriVariables);
        MockMvcRequests.acceptJson(request);
        for (Map.Entry<String, String> entry : queryValues.entrySet()) {
            MockMvcRequests.param(request, entry.getKey(), entry.getValue());
        }
        if (jsonBody != null) {
            MediaType contentType = MediaType.APPLICATION_JSON;
            if (creator != null && creator.spec().requiredContentType() != null) {
                try {
                    contentType = MediaType.parseMediaType(creator.spec().requiredContentType());
                } catch (RuntimeException e) {
                    return CreationAttempt.failure(
                            "Invalid declared content type '" + creator.spec().requiredContentType() + "'");
                }
            }
            MockMvcRequests.jsonBody(request, contentType, jsonBody);
        }

        try {
            userA.apply(request);
        } catch (RuntimeException e) {
            return CreationAttempt.failure("User A identity provider failed: " + messageOf(e));
        }

        MvcResult result;
        try {
            result = mockMvc.perform(request).andReturn();
        } catch (Exception e) {
            return CreationAttempt.failure("POST " + displayPath + " could not be executed: " + messageOf(e));
        }

        MockHttpServletResponse response = result.getResponse();
        int status = response.getStatus();
        String body;
        try {
            body = response.getContentAsString(StandardCharsets.UTF_8);
        } catch (Exception e) {
            body = "";
        }
        if (status < 200 || status >= 300) {
            return CreationAttempt.failure(
                    "POST " + displayPath + " returned HTTP " + status + snippet(body));
        }

        IdExtractionConfig.TargetConfig targetIds = idExtraction.forTarget(targetSpec.pathTemplate());
        Extraction extraction = extractResponseBindings(
                body, response.getHeader("Location"), targetSpec, targetIds);
        if (!extraction.success()) {
            return CreationAttempt.failure(
                    "POST " + displayPath + " returned HTTP " + status + " but "
                            + extraction.failureReason() + snippet(body));
        }
        return CreationAttempt.success(
                extraction.resourceId(), canaries, extraction.bindings(), queryValues);
    }

    private QueryResolution resolveCreatorQuery(
            DiscoveredEndpoint creator,
            String collectionPath,
            Map<String, String> creatorBindings,
            boolean synthesizeDefaults) {
        Map<String, String> configured = registry.queryFor(HttpMethod.POST, collectionPath).orElse(Map.of());
        List<QueryParameter> declared = creator == null ? List.of() : creator.queryParameters();
        Map<String, String> values = new LinkedHashMap<>();
        List<String> missing = new ArrayList<>();
        Set<String> declaredNames = new LinkedHashSet<>();
        for (QueryParameter parameter : declared) {
            declaredNames.add(parameter.name());
            String value = configured.get(parameter.name());
            if (value == null) {
                String binding = creatorBindings.get(parameter.name());
                if (binding != null && !binding.isBlank()) {
                    value = binding;
                }
            }
            if (value == null && parameter.required()) {
                if (synthesizeDefaults) {
                    value = synthesizeQueryDefault(parameter.type());
                    if (value == null) {
                        return QueryResolution.failure(
                                "Cannot synthesize required creator query parameter '" + parameter.name()
                                        + "' of type " + parameter.type().getSimpleName()
                                        + " for POST " + collectionPath);
                    }
                } else {
                    missing.add(parameter.name());
                }
            }
            if (value != null) {
                values.put(parameter.name(), value);
            }
        }
        if (!missing.isEmpty()) {
            return QueryResolution.failure(
                    "POST " + collectionPath + " is missing required creator query parameter(s) " + missing
                            + "; configure them with .seedQuery(...) or @OwnerSeed(query = ...)");
        }
        for (Map.Entry<String, String> entry : configured.entrySet()) {
            if (!declaredNames.contains(entry.getKey())) {
                values.put(entry.getKey(), entry.getValue());
            }
        }
        return QueryResolution.success(values);
    }

    private static String synthesizeQueryDefault(Class<?> type) {
        if (type == String.class || type == CharSequence.class) {
            return "ownercheck";
        }
        if (type == boolean.class || type == Boolean.class) {
            return "true";
        }
        if (type == char.class || type == Character.class) {
            return "a";
        }
        if (type == int.class || type == Integer.class
                || type == long.class || type == Long.class
                || type == short.class || type == Short.class
                || type == byte.class || type == Byte.class
                || type == BigInteger.class || type == BigDecimal.class || type == Number.class) {
            return "1";
        }
        if (type == double.class || type == Double.class
                || type == float.class || type == Float.class) {
            return "1.0";
        }
        if (type.isEnum()) {
            Object[] constants = type.getEnumConstants();
            return constants == null || constants.length == 0
                    ? null
                    : ((Enum<?>) constants[0]).name();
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

    private static String withQuery(String path, Map<String, String> queryValues) {
        if (queryValues.isEmpty()) {
            return path;
        }
        StringBuilder result = new StringBuilder(path).append('?');
        boolean first = true;
        for (Map.Entry<String, String> entry : queryValues.entrySet()) {
            if (!first) {
                result.append('&');
            }
            result.append(entry.getKey()).append('=').append(entry.getValue());
            first = false;
        }
        return result.toString();
    }

    private Extraction extractResponseBindings(
            String body, String location, EndpointSpec targetSpec, IdExtractionConfig.TargetConfig config) {
        JsonNode root = parseBody(body);
        if (config.hasBindings()) {
            List<String> knownParameters = new ArrayList<>();
            knownParameters.addAll(targetSpec.pathVariables());
            knownParameters.addAll(targetSpec.queryParams());
            List<String> unknown = config.bindings().keySet().stream()
                    .filter(parameter -> !knownParameters.contains(parameter))
                    .toList();
            if (!unknown.isEmpty()) {
                return Extraction.failure(
                        "idBindings references parameter(s) " + unknown + " that are not path variables or query parameters of "
                                + targetSpec.pathTemplate());
            }
            Map<String, String> values = new LinkedHashMap<>();
            List<String> missing = new ArrayList<>();
            for (Map.Entry<String, String> entry : config.bindings().entrySet()) {
                String value = root == null ? null : JsonPaths.read(root, entry.getValue());
                if (value == null) {
                    missing.add(entry.getKey() + " -> " + entry.getValue());
                } else {
                    values.put(entry.getKey(), value);
                }
            }
            if (!missing.isEmpty()) {
                return Extraction.failure("could not extract id binding(s) " + missing + " from the JSON response");
            }
            return Extraction.composite(selectResourceId(targetSpec, values), values);
        }

        String explicitPath = config.explicitIdPath();
        if (explicitPath != null) {
            String id = root == null ? null : JsonPaths.read(root, explicitPath);
            if (id == null) {
                return Extraction.failure("no id was found at configured JSON path '" + explicitPath + "'");
            }
            return Extraction.single(id);
        }

        List<String> candidates = defaultIdPaths(targetSpec);
        if (root != null) {
            for (String candidate : candidates) {
                String id = JsonPaths.read(root, candidate);
                if (id != null) {
                    return Extraction.single(id);
                }
            }
        }
        String locationId = locationId(location);
        if (locationId != null) {
            return Extraction.single(locationId);
        }
        return Extraction.failure(
                "no id was found in JSON paths " + candidates + " or the Location header");
    }

    private JsonNode parseBody(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            return objectMapper.readTree(body);
        } catch (Exception e) {
            return null;
        }
    }

    private static List<String> defaultIdPaths(EndpointSpec targetSpec) {
        LinkedHashSet<String> paths = new LinkedHashSet<>();
        paths.add("id");
        paths.add("uuid");
        paths.add("orderId");
        if (!targetSpec.pathVariables().isEmpty()) {
            List<String> variables = targetSpec.pathVariables();
            paths.add(variables.get(variables.size() - 1));
        } else if (targetSpec.queryParams().size() == 1) {
            paths.add(targetSpec.queryParams().get(0));
        }
        paths.add("data.id");
        return List.copyOf(paths);
    }

    private static String selectResourceId(EndpointSpec targetSpec, Map<String, String> bindings) {
        if (!targetSpec.pathVariables().isEmpty()) {
            List<String> variables = targetSpec.pathVariables();
            String lastPathVariable = variables.get(variables.size() - 1);
            if (bindings.containsKey(lastPathVariable)) {
                return bindings.get(lastPathVariable);
            }
        }
        for (String queryParam : targetSpec.queryParams()) {
            if (bindings.containsKey(queryParam)) {
                return bindings.get(queryParam);
            }
        }
        return bindings.values().iterator().next();
    }

    private static String locationId(String location) {
        if (location == null || location.isBlank()) {
            return null;
        }
        String path = location.trim();
        int query = path.indexOf('?');
        if (query >= 0) {
            path = path.substring(0, query);
        }
        int fragment = path.indexOf('#');
        if (fragment >= 0) {
            path = path.substring(0, fragment);
        }
        while (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        int slash = path.lastIndexOf('/');
        String segment = slash >= 0 ? path.substring(slash + 1) : path;
        if (segment.isBlank()) {
            return null;
        }
        try {
            String decoded = URLDecoder.decode(segment, StandardCharsets.UTF_8);
            return decoded.isBlank() ? null : decoded;
        } catch (IllegalArgumentException e) {
            return segment;
        }
    }

    /** Finds the audited endpoint whose path shape matches the collection prefix up to a placeholder. */
    private static DiscoveredEndpoint findParentEndpoint(
            String collectionPath, int placeholderIndex, List<DiscoveredEndpoint> allEndpoints) {
        List<String> segments = List.of(collectionPath.substring(1).split("/"));
        int seenPlaceholders = 0;
        int placeholderSegment = -1;
        for (int i = 0; i < segments.size(); i++) {
            if (isWholePlaceholder(segments.get(i))) {
                if (seenPlaceholders == placeholderIndex) {
                    placeholderSegment = i;
                    break;
                }
                seenPlaceholders++;
            }
        }
        if (placeholderSegment < 0) {
            return null;
        }
        List<String> prefixShape = new ArrayList<>();
        for (int i = 0; i <= placeholderSegment; i++) {
            prefixShape.add(shapeOf(segments.get(i)));
        }

        return allEndpoints.stream()
                .filter(DiscoveredEndpoint::isAttackTarget)
                .filter(endpoint -> shapeOfPath(endpoint.spec().pathTemplate()).equals(prefixShape))
                .sorted(Comparator.comparingInt(endpoint -> endpoint.spec().httpMethod() == HttpMethod.GET ? 0 : 1))
                .findFirst()
                .orElse(null);
    }

    private static List<String> shapeOfPath(String pathTemplate) {
        String trimmed = pathTemplate.startsWith("/") ? pathTemplate.substring(1) : pathTemplate;
        if (trimmed.isEmpty()) {
            return List.of();
        }
        List<String> shape = new ArrayList<>();
        for (String segment : trimmed.split("/")) {
            shape.add(shapeOf(segment));
        }
        return shape;
    }

    private static String shapeOf(String segment) {
        return isWholePlaceholder(segment) ? "{}" : segment;
    }

    private static boolean isWholePlaceholder(String segment) {
        return segment.startsWith("{") && segment.endsWith("}");
    }

    private static String resolvePath(String template, List<String> names, Object[] values) {
        String resolved = template;
        for (int i = 0; i < names.size(); i++) {
            resolved = resolved.replace("{" + names.get(i) + "}", String.valueOf(values[i]));
        }
        return resolved;
    }

    private static String snippet(String body) {
        if (body == null || body.isBlank()) {
            return "";
        }
        String compact = body.replaceAll("\\s+", " ").trim();
        if (compact.length() > MAX_BODY_SNIPPET) {
            compact = compact.substring(0, MAX_BODY_SNIPPET) + "...";
        }
        return " (response: " + compact + ")";
    }

    private static String messageOf(Throwable throwable) {
        return throwable.getMessage() == null ? throwable.getClass().getSimpleName() : throwable.getMessage();
    }

    private record QueryResolution(Map<String, String> values, String failureReason) {
        static QueryResolution success(Map<String, String> values) {
            return new QueryResolution(
                    Collections.unmodifiableMap(new LinkedHashMap<>(values)), "");
        }

        static QueryResolution failure(String reason) {
            return new QueryResolution(Map.of(), reason);
        }

        boolean success() {
            return failureReason.isEmpty();
        }
    }

    private record AutoAttempt(SeedOutcome outcome, String failureReason) {
        static AutoAttempt success(SeedOutcome outcome) {
            return new AutoAttempt(outcome, "");
        }

        static AutoAttempt failure(String reason) {
            return new AutoAttempt(null, reason);
        }
    }

    private record Extraction(String resourceId, Map<String, String> bindings, String failureReason) {
        static Extraction single(String resourceId) {
            return new Extraction(resourceId, Map.of(), "");
        }

        static Extraction composite(String resourceId, Map<String, String> bindings) {
            return new Extraction(resourceId, Map.copyOf(bindings), "");
        }

        static Extraction failure(String reason) {
            return new Extraction(null, Map.of(), reason);
        }

        boolean success() {
            return resourceId != null;
        }
    }

    private record CreationAttempt(
            boolean success,
            String resourceId,
            Set<String> canaries,
            Map<String, String> extractedBindings,
            Map<String, String> creatorQueryParameters,
            String failureReason) {
        static CreationAttempt success(
                String resourceId,
                Set<String> canaries,
                Map<String, String> extractedBindings,
                Map<String, String> creatorQueryParameters) {
            return new CreationAttempt(
                    true,
                    resourceId,
                    Set.copyOf(canaries),
                    Map.copyOf(extractedBindings),
                    Map.copyOf(creatorQueryParameters),
                    "");
        }

        static CreationAttempt failure(String reason) {
            return new CreationAttempt(false, null, Set.of(), Map.of(), Map.of(), reason);
        }
    }

    /** Turns a successful POST into a fully bound {@link SeededResource}. */
    private final class SeededOutcomeFactory {

        private final DiscoveredEndpoint target;
        private final Map<String, String> parentBindings;

        private SeededOutcomeFactory(DiscoveredEndpoint target, Map<String, String> parentBindings) {
            this.target = target;
            this.parentBindings = parentBindings;
        }

        private SeedOutcome build(CreationAttempt attempt, String tier) {
            EndpointSpec spec = target.spec();
            Map<String, String> bindings = new LinkedHashMap<>(parentBindings);
            for (String queryParam : spec.queryParams()) {
                String value = attempt.creatorQueryParameters().get(queryParam);
                if (value != null && !value.isBlank()) {
                    bindings.put(queryParam, value);
                }
            }
            bindings.putAll(attempt.extractedBindings());

            if (!spec.pathVariables().isEmpty()) {
                String lastPathVariable = spec.pathVariables().get(spec.pathVariables().size() - 1);
                bindings.put(lastPathVariable, attempt.resourceId());
            } else if (spec.queryParams().size() == 1) {
                bindings.putIfAbsent(spec.queryParams().get(0), attempt.resourceId());
            } else if (spec.queryParams().size() > 1 && attempt.extractedBindings().isEmpty()) {
                return SeedOutcome.failed(
                        "Created " + target.key() + " (" + tier + ") but the route has "
                                + spec.queryParams().size() + " query parameters and only the created id is known: "
                                + spec.queryParams());
            }

            SeededResource seed = new SeededResource(
                    spec, userAId, attempt.resourceId(), attempt.canaries(), bindings);
            List<String> missing = TestCase.missingParameters(
                    spec, TestCase.resolveBindings(spec, seed));
            if (!missing.isEmpty()) {
                return SeedOutcome.failed(
                        "Created " + target.key() + " (" + tier + ") but could not bind parameter(s) " + missing);
            }
            return SeedOutcome.seeded(seed, tier);
        }
    }
}
