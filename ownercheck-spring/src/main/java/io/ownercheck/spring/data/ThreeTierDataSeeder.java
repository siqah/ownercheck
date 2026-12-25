package io.ownercheck.spring.data;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.identity.IdentityProvider;
import io.ownercheck.spring.support.Canaries;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Creates User A's records using the three-tier strategy:
 *
 * <ol>
 *   <li><b>Tier 1</b>: a ready-made {@code SeededResource} or an explicit
 *       {@code .seed(...)} / {@code @OwnerSeed} payload recipe for the creating POST.</li>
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
    private final String userAId;
    private final IdentityProvider userA;
    private final AutoPayloadFactory payloadFactory;

    public ThreeTierDataSeeder(
            MockMvc mockMvc,
            ObjectMapper objectMapper,
            SeedRegistry registry,
            String userAId,
            IdentityProvider userA) {
        this.mockMvc = Objects.requireNonNull(mockMvc, "mockMvc");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.registry = Objects.requireNonNull(registry, "registry");
        if (userAId == null || userAId.isBlank()) {
            throw new IllegalArgumentException("userAId must not be blank");
        }
        this.userAId = userAId;
        this.userA = Objects.requireNonNull(userA, "userA");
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
            SeedOutcome direct = tryDirectSeed(target);
            if (direct != null) {
                return direct;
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
                String targetVariable = targetPathVariables.get(i);
                targetBindings.put(targetVariable, parent.resource().resourceId());
                for (String variable : targetPathVariables) {
                    String value = parent.resource().parameterValues().get(variable);
                    if (value != null && !value.isBlank()) {
                        targetBindings.putIfAbsent(variable, value);
                    }
                }
            }

            SeedRegistry.SeedRecipe recipe = registry.recipe(HttpMethod.POST, collectionPath).orElse(null);
            String tier1Failure = "no explicit .seed(...) recipe or @OwnerSeed payload for POST " + collectionPath;
            if (recipe != null) {
                CreationAttempt tier1 = createFromRecipe(recipe, collectionPath, creator, creatorBindings);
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

    private SeedOutcome tryDirectSeed(DiscoveredEndpoint target) {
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
            Map<String, String> creatorBindings) {
        Object payload;
        try {
            payload = recipe.payloadSupplier().get();
        } catch (RuntimeException e) {
            return CreationAttempt.failure(recipe.origin() + " supplier failed: " + messageOf(e));
        }
        if (payload == null) {
            return CreationAttempt.failure(recipe.origin() + " supplier returned null");
        }

        Set<String> canaries = recipe.canaryValues() != null
                ? recipe.canaryValues()
                : Canaries.detectIn(payload, objectMapper);
        if (canaries.isEmpty()) {
            return CreationAttempt.failure(
                    recipe.origin() + " payload contains no canary marker; include a string containing CANARY "
                            + "(or starting with OC-) or register the recipe with explicit canary values");
        }

        String json;
        try {
            json = objectMapper.writeValueAsString(payload);
        } catch (Exception e) {
            return CreationAttempt.failure(recipe.origin() + " payload could not be serialized: " + messageOf(e));
        }
        return executeCreate(collectionPath, creator, creatorBindings, json, canaries);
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

        CreationAttempt attempt = executeCreate(collectionPath, creator, creatorBindings, json, canaries);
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
            Set<String> canaries) {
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

        String resolvedPath = resolvePath(collectionPath, pathVariables, uriVariables);
        MockHttpServletRequestBuilder request = MockMvcRequestBuilders.request(
                org.springframework.http.HttpMethod.POST, collectionPath, uriVariables);
        request.accept(MediaType.APPLICATION_JSON);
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
            request.contentType(contentType).content(jsonBody);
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
            return CreationAttempt.failure("POST " + resolvedPath + " could not be executed: " + messageOf(e));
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
                    "POST " + resolvedPath + " returned HTTP " + status + snippet(body));
        }

        String id = extractId(body, response.getHeader("Location"));
        if (id == null) {
            return CreationAttempt.failure(
                    "POST " + resolvedPath + " returned HTTP " + status
                            + " but no id was found in JSON field 'id' or the Location header" + snippet(body));
        }
        return CreationAttempt.success(id, canaries);
    }

    private String extractId(String body, String location) {
        if (body != null && !body.isBlank()) {
            try {
                JsonNode root = objectMapper.readTree(body);
                JsonNode idNode = root == null ? null : root.get("id");
                if (idNode == null && root != null && root.path("data").isObject()) {
                    idNode = root.path("data").get("id");
                }
                if (idNode != null && (idNode.isNumber() || idNode.isTextual())) {
                    String id = idNode.asText().trim();
                    if (!id.isEmpty()) {
                        return id;
                    }
                }
            } catch (Exception ignored) {
                // Fall through to the Location header.
            }
        }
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

    private record AutoAttempt(SeedOutcome outcome, String failureReason) {
        static AutoAttempt success(SeedOutcome outcome) {
            return new AutoAttempt(outcome, "");
        }

        static AutoAttempt failure(String reason) {
            return new AutoAttempt(null, reason);
        }
    }

    private record CreationAttempt(boolean success, String resourceId, Set<String> canaries, String failureReason) {
        static CreationAttempt success(String resourceId, Set<String> canaries) {
            return new CreationAttempt(true, resourceId, Set.copyOf(canaries), "");
        }

        static CreationAttempt failure(String reason) {
            return new CreationAttempt(false, null, Set.of(), reason);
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

            if (!spec.pathVariables().isEmpty()) {
                String lastPathVariable = spec.pathVariables().get(spec.pathVariables().size() - 1);
                bindings.put(lastPathVariable, attempt.resourceId());
            } else if (spec.queryParams().size() == 1) {
                bindings.put(spec.queryParams().get(0), attempt.resourceId());
            } else if (spec.queryParams().size() > 1) {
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
