package io.ownercheck.spring.attack;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.MutationObservation;
import io.ownercheck.core.model.ResponseSnapshot;
import io.ownercheck.core.model.TestCase;
import io.ownercheck.core.verify.CanaryMatcher;
import io.ownercheck.core.verify.LeakVerifier;
import io.ownercheck.spring.data.AutoPayloadFactory;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.discovery.SpringEndpointDiscovery;
import io.ownercheck.spring.identity.IdentityProvider;
import io.ownercheck.spring.support.Canaries;
import io.ownercheck.spring.support.MockMvcRequests;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Executes planned attacks through MockMvc as User B and verifies them.
 *
 * <p>Read-only checks send one request. Mutating checks send a synthetic payload
 * carrying a fresh attacker canary, then observe User A's resource through the sibling
 * GET endpoint or, when that is missing, through the collection GET. A mutation is
 * never called vulnerable based on a bare 2xx alone.</p>
 */
public final class MockMvcAttackExecutor {

    private static final int MAX_REDIRECTS = 3;

    private final MockMvc mockMvc;
    private final ObjectMapper objectMapper;
    private final IdentityProvider userA;
    private final IdentityProvider userB;
    private final LeakVerifier verifier;
    private final AttackBodyRegistry attackBodies;
    private final AttackOptions options;
    private final AutoPayloadFactory payloadFactory = new AutoPayloadFactory();
    private final Map<String, DiscoveredEndpoint> endpointsByKey;

    public MockMvcAttackExecutor(
            MockMvc mockMvc,
            IdentityProvider userA,
            IdentityProvider userB,
            LeakVerifier verifier,
            List<DiscoveredEndpoint> allEndpoints,
            ObjectMapper objectMapper,
            AttackBodyRegistry attackBodies) {
        this(mockMvc, userA, userB, verifier, allEndpoints, objectMapper, attackBodies, AttackOptions.defaults());
    }

    public MockMvcAttackExecutor(
            MockMvc mockMvc,
            IdentityProvider userA,
            IdentityProvider userB,
            LeakVerifier verifier,
            List<DiscoveredEndpoint> allEndpoints,
            ObjectMapper objectMapper,
            AttackBodyRegistry attackBodies,
            AttackOptions options) {
        this.mockMvc = Objects.requireNonNull(mockMvc, "mockMvc");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.userA = Objects.requireNonNull(userA, "userA");
        this.userB = Objects.requireNonNull(userB, "userB");
        this.verifier = Objects.requireNonNull(verifier, "verifier");
        this.attackBodies = Objects.requireNonNull(attackBodies, "attackBodies");
        this.options = options == null ? AttackOptions.defaults() : options;
        Map<String, DiscoveredEndpoint> byKey = new LinkedHashMap<>();
        for (DiscoveredEndpoint endpoint : allEndpoints) {
            byKey.putIfAbsent(endpoint.key(), endpoint);
        }
        this.endpointsByKey = Map.copyOf(byKey);
    }

    /** Executes one planned case and returns its verified finding. */
    public Finding execute(TestCase testCase, DiscoveredEndpoint target) {
        Objects.requireNonNull(testCase, "testCase");
        Objects.requireNonNull(target, "target");
        Finding finding = testCase.endpoint().httpMethod() == HttpMethod.GET
                ? executeRead(testCase, target, userB)
                : executeMutation(testCase, target, userB);
        if (options.probeUnauthenticated()
                && finding.status() != FindingStatus.VULNERABLE
                && finding.status() != FindingStatus.UNVERIFIED) {
            Finding anonymous = testCase.endpoint().httpMethod() == HttpMethod.GET
                    ? executeRead(testCase, target, options.anonymous())
                    : executeMutation(testCase, target, options.anonymous());
            if (anonymous.status() == FindingStatus.VULNERABLE) {
                return new Finding(
                        FindingStatus.VULNERABLE,
                        finding.endpoint(),
                        finding.requestSummary() + " (unauthenticated)",
                        anonymous.responseStatus(),
                        "Unauthenticated probe: " + anonymous.evidence());
            }
        }
        return finding;
    }

    private Finding executeRead(TestCase testCase, DiscoveredEndpoint target, IdentityProvider attacker) {
        if (target.hasRequestBody()) {
            return unverified(testCase, 0,
                    "GET endpoint declares an @RequestBody; ownercheck does not synthesize read bodies in v1");
        }
        RawResponse ownerBaseline = perform(
                testCase.endpoint(), testCase.parameterValues(), userA, null);
        RawResponse attack = perform(
                testCase.endpoint(), testCase.parameterValues(), attacker, null);
        if (!attack.executed()) {
            return unverified(testCase, 0, "GET attack request could not be executed: " + attack.failureReason());
        }
        String baselineBody = ownerBaseline.executed() && ownerBaseline.successful() ? ownerBaseline.body() : "";
        ResponseSnapshot snapshot = new ResponseSnapshot(
                attack.status(), attack.body(), attack.headers(), MutationObservation.notObserved(), baselineBody);
        return verifier.verify(testCase, snapshot);
    }

    private Finding executeMutation(TestCase testCase, DiscoveredEndpoint target, IdentityProvider attacker) {
        Set<String> attackerCanaries = Set.of();
        String attackBody = null;
        AttackBodyRegistry.AttackBody explicitBody = attackBodies
                .bodyFor(target.spec().httpMethod(), target.spec().pathTemplate())
                .orElse(null);
        if (explicitBody != null) {
            PreparedBody prepared = prepareExplicitBody(target, explicitBody);
            if (prepared.failureReason() != null) {
                return unverified(testCase, 0, prepared.failureReason());
            }
            attackerCanaries = prepared.canaries();
            attackBody = prepared.json();
        } else if (target.hasRequestBody()) {
            String attackerCanary = Canaries.attackerCanary();
            try {
                AutoPayloadFactory.GeneratedPayload payload =
                        payloadFactory.generate(target.requestBodyType(), attackerCanary);
                attackerCanaries = payload.canaryValues();
                attackBody = serialize(payload.payload());
            } catch (AutoPayloadFactory.PayloadGenerationException e) {
                return unverified(testCase, 0,
                        "Could not build an attack payload for " + target.key() + ": " + e.getMessage());
            } catch (Exception e) {
                return unverified(testCase, 0,
                        "Could not serialize an attack payload for " + target.key() + ": " + messageOf(e));
            }
        }
        if (attackBody != null) {
            attackBody = JsonBodies.injectIds(attackBody, testCase.parameterValues(), objectMapper);
        }

        ObservationPlan observationPlan = observationPlan(target);
        RawResponse baseline = null;
        String observationBlocker = observationPlan.blocker();
        if (observationBlocker == null) {
            baseline = perform(observationPlan.spec(), observationPlan.bindings(testCase), userA, null);
            if (!baseline.executed()) {
                observationBlocker = "baseline GET as User A could not be executed: " + baseline.failureReason();
            } else if (!baseline.successful()) {
                observationBlocker = "baseline GET as User A returned HTTP " + baseline.status()
                        + ", so a post-attack change could not be attributed";
            }
        }

        RawResponse attack = perform(testCase.endpoint(), testCase.parameterValues(), attacker, attackBody);
        if (!attack.executed()) {
            return unverified(testCase, 0,
                    "Mutating attack request could not be executed: " + attack.failureReason());
        }

        MutationObservation observation = MutationObservation.notObserved();
        if (!attack.successful()) {
            // The verifier will classify a blocked mutation as SAFE (or UNVERIFIED for odd statuses).
        } else if (observationBlocker != null) {
            observation = new MutationObservation(false, false, observationBlocker);
        } else {
            RawResponse followUp = perform(observationPlan.spec(), observationPlan.bindings(testCase), userA, null);
            observation = observeMutation(
                    testCase, target, observationPlan, baseline, attack, followUp, attackerCanaries);
        }

        ResponseSnapshot snapshot = new ResponseSnapshot(
                attack.status(), attack.body(), attack.headers(), observation);
        return verifier.verify(testCase, snapshot);
    }

    private ObservationPlan observationPlan(DiscoveredEndpoint target) {
        DiscoveredEndpoint readSibling = endpointsByKey.get(endpointKey(HttpMethod.GET, target.spec().pathTemplate()));
        if (readSibling != null) {
            return ObservationPlan.sibling(readSibling.spec());
        }
        String collectionPath = target.spec().collectionPath();
        DiscoveredEndpoint collectionGet = endpointsByKey.get(endpointKey(HttpMethod.GET, collectionPath));
        if (collectionGet != null) {
            return ObservationPlan.collection(collectionGet.spec());
        }
        return ObservationPlan.missing("no GET endpoint exists at " + target.spec().pathTemplate()
                + " or collection " + collectionPath + " to observe User A's state");
    }

    private MutationObservation observeMutation(
            TestCase testCase,
            DiscoveredEndpoint target,
            ObservationPlan plan,
            RawResponse baseline,
            RawResponse attack,
            RawResponse followUp,
            Set<String> attackerCanaries) {
        if (!followUp.executed()) {
            return new MutationObservation(false, false,
                    "post-attack GET as User A could not be executed: " + followUp.failureReason());
        }

        if (plan.collection()) {
            return observeCollection(testCase, target, baseline, attack, followUp, attackerCanaries);
        }

        HttpMethod method = target.spec().httpMethod();
        if (method == HttpMethod.DELETE) {
            if (followUp.status() == 404 || followUp.status() == 410) {
                return MutationObservation.changed(
                        "User A's baseline GET returned HTTP " + baseline.status()
                                + "; after User B's DELETE, User A's follow-up GET returned HTTP "
                                + followUp.status() + " (resource removed)" + ownerCanaryEvidence(testCase));
            }
            if (followUp.successful()) {
                return MutationObservation.unchanged(
                        "User A's follow-up GET still returned HTTP " + followUp.status()
                                + " after User B's DELETE");
            }
            return new MutationObservation(false, false,
                    "User A's follow-up GET returned unexpected HTTP " + followUp.status()
                            + " after User B's DELETE");
        }

        if (followUp.successful()) {
            String persistedCanary = CanaryMatcher.firstMatch(attackerCanaries, followUp.body());
            if (persistedCanary != null) {
                return MutationObservation.changed(
                        "User A's follow-up GET contained attacker canary '" + persistedCanary
                                + "' after User B's HTTP " + attack.status() + " request"
                                + ownerCanaryEvidence(testCase));
            }
            String diff = JsonBodies.fieldDiff(baseline.body(), followUp.body(), objectMapper);
            if (diff != null) {
                return MutationObservation.changed(diff + " after User B's HTTP " + attack.status()
                        + " request" + ownerCanaryEvidence(testCase));
            }
            if (!attackerCanaries.isEmpty()) {
                if (followUp.body().isBlank()) {
                    return new MutationObservation(false, false,
                            "User A's follow-up GET returned HTTP " + followUp.status()
                                    + " with an empty body; state change could not be observed");
                }
                return MutationObservation.unchanged(
                        "User A's follow-up GET returned HTTP " + followUp.status()
                                + " without any attacker canary from the attack payload");
            }
            if (followUp.body().equals(baseline.body())) {
                return MutationObservation.unchanged(
                        "User A's follow-up GET matched the baseline response (HTTP " + followUp.status() + ")");
            }
            return new MutationObservation(false, false,
                    "User A's follow-up GET differed from the baseline, but the attack payload carried no canary "
                            + "to attribute the change");
        }
        if (followUp.status() == 404 || followUp.status() == 410) {
            return MutationObservation.changed(
                    "User A's baseline GET returned HTTP " + baseline.status()
                            + "; after User B's HTTP " + attack.status() + " request, User A's follow-up GET returned HTTP "
                            + followUp.status() + " (resource no longer readable by its owner)"
                            + ownerCanaryEvidence(testCase));
        }
        return new MutationObservation(false, false,
                "User A's follow-up GET returned unexpected HTTP " + followUp.status());
    }

    private MutationObservation observeCollection(
            TestCase testCase,
            DiscoveredEndpoint target,
            RawResponse baseline,
            RawResponse attack,
            RawResponse followUp,
            Set<String> attackerCanaries) {
        if (!followUp.successful()) {
            return new MutationObservation(false, false,
                    "collection GET as User A returned HTTP " + followUp.status() + " after the mutation");
        }
        String resourceId = testCase.resource().resourceId();
        HttpMethod method = target.spec().httpMethod();
        if (method == HttpMethod.DELETE) {
            boolean presentBefore = baseline.body().contains(resourceId);
            boolean presentAfter = followUp.body().contains(resourceId);
            if (presentBefore && !presentAfter) {
                return MutationObservation.changed(
                        "User A's collection GET no longer contained resource id '" + resourceId
                                + "' after User B's DELETE" + ownerCanaryEvidence(testCase));
            }
            if (presentAfter) {
                return MutationObservation.unchanged(
                        "User A's collection GET still contained resource id '" + resourceId + "' after DELETE");
            }
            return new MutationObservation(false, false,
                    "collection GET did not contain resource id '" + resourceId + "' even before the DELETE");
        }
        String persisted = CanaryMatcher.firstMatch(attackerCanaries, followUp.body());
        if (persisted != null) {
            return MutationObservation.changed(
                    "User A's collection GET contained attacker canary '" + persisted
                            + "' after User B's HTTP " + attack.status() + " request"
                            + ownerCanaryEvidence(testCase));
        }
        String diff = JsonBodies.fieldDiff(baseline.body(), followUp.body(), objectMapper);
        if (diff != null) {
            return MutationObservation.changed(diff + " on the collection GET after User B's HTTP "
                    + attack.status() + " request" + ownerCanaryEvidence(testCase));
        }
        return MutationObservation.unchanged(
                "User A's collection GET was unchanged after User B's HTTP " + attack.status() + " request");
    }

    private PreparedBody prepareExplicitBody(
            DiscoveredEndpoint target, AttackBodyRegistry.AttackBody explicitBody) {
        Object payload;
        try {
            payload = explicitBody.bodySupplier().get();
        } catch (RuntimeException e) {
            return PreparedBody.failure("Explicit attack body for " + target.key() + " from "
                    + explicitBody.origin() + " failed: " + messageOf(e));
        }
        if (payload == null) {
            return PreparedBody.failure("Explicit attack body for " + target.key() + " from "
                    + explicitBody.origin() + " returned null");
        }
        String json;
        try {
            json = serialize(payload);
        } catch (Exception e) {
            return PreparedBody.failure("Explicit attack body for " + target.key() + " from "
                    + explicitBody.origin() + " could not be serialized: " + messageOf(e));
        }
        return PreparedBody.success(json, Canaries.detectIn(payload, objectMapper));
    }

    private RawResponse perform(
            EndpointSpec spec,
            Map<String, String> allBindings,
            IdentityProvider identity,
            String jsonBody) {
        RawResponse current = performOnce(spec, allBindings, identity, jsonBody, spec.pathTemplate(), spec.httpMethod());
        if (!options.followRedirects() || !current.executed()) {
            return current;
        }
        int hops = 0;
        while (current.executed() && current.status() >= 300 && current.status() < 400 && hops < MAX_REDIRECTS) {
            String location = header(current.headers(), "Location");
            if (location == null || location.isBlank()) {
                break;
            }
            current = performOnce(spec, allBindings, identity, jsonBody, location, HttpMethod.GET);
            hops++;
        }
        return current;
    }

    private RawResponse performOnce(
            EndpointSpec spec,
            Map<String, String> allBindings,
            IdentityProvider identity,
            String jsonBody,
            String path,
            HttpMethod method) {
        MockHttpServletRequestBuilder request;
        if (path.equals(spec.pathTemplate())) {
            Object[] uriVariables = new Object[spec.pathVariables().size()];
            for (int i = 0; i < spec.pathVariables().size(); i++) {
                String name = spec.pathVariables().get(i);
                String value = allBindings.get(name);
                if (value == null || value.isBlank()) {
                    return RawResponse.failure("No binding for path variable '" + name + "'");
                }
                uriVariables[i] = value;
            }
            request = MockMvcRequestBuilders.request(
                    org.springframework.http.HttpMethod.valueOf(method.name()),
                    spec.pathTemplate(),
                    uriVariables);
            for (String queryParam : spec.queryParams()) {
                String value = allBindings.get(queryParam);
                if (value == null || value.isBlank()) {
                    return RawResponse.failure("No binding for query parameter '" + queryParam + "'");
                }
                MockMvcRequests.queryParam(request, queryParam, value);
            }
        } else {
            request = MockMvcRequestBuilders.request(
                    org.springframework.http.HttpMethod.valueOf(method.name()),
                    path);
        }
        MockMvcRequests.acceptJson(request);
        if (jsonBody != null && path.equals(spec.pathTemplate())) {
            try {
                MediaType contentType = spec.requiredContentType() == null
                        ? MediaType.APPLICATION_JSON
                        : MediaType.parseMediaType(spec.requiredContentType());
                MockMvcRequests.jsonBody(request, contentType, jsonBody);
            } catch (RuntimeException e) {
                return RawResponse.failure("Invalid content type or body: " + messageOf(e));
            }
        }

        try {
            identity.apply(request);
        } catch (RuntimeException e) {
            return RawResponse.failure("identity provider failed: " + messageOf(e));
        }

        try {
            MvcResult result = mockMvc.perform(request).andReturn();
            MockHttpServletResponse response = result.getResponse();
            String body = response.getContentAsString(StandardCharsets.UTF_8);
            Map<String, String> headers = new LinkedHashMap<>();
            for (String headerName : response.getHeaderNames()) {
                headers.put(headerName, response.getHeader(headerName));
            }
            return RawResponse.executed(response.getStatus(), body, headers);
        } catch (Exception e) {
            return RawResponse.failure(messageOf(e));
        }
    }

    private String serialize(Object value) throws Exception {
        return objectMapper.writeValueAsString(value);
    }

    private static String header(Map<String, String> headers, String name) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private static String ownerCanaryEvidence(TestCase testCase) {
        return testCase.resource().canaryValues().stream()
                .findFirst()
                .map(canary -> " (owner canary '" + canary + "')")
                .orElse("");
    }

    private static String endpointKey(HttpMethod method, String pathTemplate) {
        return SpringEndpointDiscovery.endpointKey(new EndpointSpec(method, pathTemplate));
    }

    private static Finding unverified(TestCase testCase, int status, String evidence) {
        return new Finding(
                FindingStatus.UNVERIFIED,
                testCase.endpoint(),
                testCase.requestSummary(),
                status,
                evidence);
    }

    private static String messageOf(Throwable throwable) {
        return throwable.getMessage() == null ? throwable.getClass().getSimpleName() : throwable.getMessage();
    }

    private record PreparedBody(String json, Set<String> canaries, String failureReason) {
        static PreparedBody success(String json, Set<String> canaries) {
            return new PreparedBody(json, Set.copyOf(canaries), null);
        }

        static PreparedBody failure(String reason) {
            return new PreparedBody(null, Set.of(), reason);
        }
    }

    private record ObservationPlan(EndpointSpec spec, boolean collection, String blocker) {
        static ObservationPlan sibling(EndpointSpec spec) {
            return new ObservationPlan(spec, false, null);
        }

        static ObservationPlan collection(EndpointSpec spec) {
            return new ObservationPlan(spec, true, null);
        }

        static ObservationPlan missing(String blocker) {
            return new ObservationPlan(null, false, blocker);
        }

        Map<String, String> bindings(TestCase testCase) {
            if (!collection || spec == null) {
                return testCase.parameterValues();
            }
            return Map.of();
        }
    }

    private record RawResponse(boolean executed, int status, String body, Map<String, String> headers, String failureReason) {
        static RawResponse executed(int status, String body, Map<String, String> headers) {
            return new RawResponse(true, status, body == null ? "" : body, Map.copyOf(headers), "");
        }

        static RawResponse failure(String reason) {
            return new RawResponse(false, 0, "", Map.of(), reason == null ? "unknown error" : reason);
        }

        boolean successful() {
            return executed && status >= 200 && status < 300;
        }
    }
}
