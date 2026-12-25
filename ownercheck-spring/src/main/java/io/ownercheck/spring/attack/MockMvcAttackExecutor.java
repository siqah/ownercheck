package io.ownercheck.spring.attack;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.MutationObservation;
import io.ownercheck.core.model.ResponseSnapshot;
import io.ownercheck.core.model.TestCase;
import io.ownercheck.core.verify.LeakVerifier;
import io.ownercheck.spring.data.AutoPayloadFactory;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.discovery.SpringEndpointDiscovery;
import io.ownercheck.spring.identity.IdentityProvider;
import io.ownercheck.spring.support.Canaries;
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

/**
 * Executes planned attacks through MockMvc as User B and verifies them.
 *
 * <p>Read-only checks send one request. Mutating checks send a synthetic payload
 * carrying a fresh attacker canary, then observe User A's resource through the sibling
 * GET endpoint: before the attack as a baseline, and after the attack to prove whether
 * User A's state actually changed. A mutation is never called vulnerable based on a
 * bare 2xx alone.</p>
 */
public final class MockMvcAttackExecutor {

    private final MockMvc mockMvc;
    private final ObjectMapper objectMapper;
    private final IdentityProvider userA;
    private final IdentityProvider userB;
    private final LeakVerifier verifier;
    private final AutoPayloadFactory payloadFactory = new AutoPayloadFactory();
    private final Map<String, DiscoveredEndpoint> endpointsByKey;

    public MockMvcAttackExecutor(
            MockMvc mockMvc,
            IdentityProvider userA,
            IdentityProvider userB,
            LeakVerifier verifier,
            List<DiscoveredEndpoint> allEndpoints,
            ObjectMapper objectMapper) {
        this.mockMvc = Objects.requireNonNull(mockMvc, "mockMvc");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.userA = Objects.requireNonNull(userA, "userA");
        this.userB = Objects.requireNonNull(userB, "userB");
        this.verifier = Objects.requireNonNull(verifier, "verifier");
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
        if (testCase.endpoint().httpMethod() == HttpMethod.GET) {
            return executeRead(testCase, target);
        }
        return executeMutation(testCase, target);
    }

    private Finding executeRead(TestCase testCase, DiscoveredEndpoint target) {
        if (target.hasRequestBody()) {
            return unverified(testCase, 0,
                    "GET endpoint declares an @RequestBody; ownercheck does not synthesize read bodies in v1");
        }
        RawResponse attack = perform(
                testCase.endpoint(), testCase.parameterValues(), userB, null);
        if (!attack.executed()) {
            return unverified(testCase, 0, "GET attack request could not be executed: " + attack.failureReason());
        }
        ResponseSnapshot snapshot = new ResponseSnapshot(
                attack.status(), attack.body(), attack.headers(), MutationObservation.notObserved());
        return verifier.verify(testCase, snapshot);
    }

    private Finding executeMutation(TestCase testCase, DiscoveredEndpoint target) {
        String attackerCanary = null;
        String attackBody = null;
        if (target.hasRequestBody()) {
            attackerCanary = Canaries.attackerCanary();
            try {
                AutoPayloadFactory.GeneratedPayload payload =
                        payloadFactory.generate(target.requestBodyType(), attackerCanary);
                attackBody = serialize(payload.payload());
            } catch (AutoPayloadFactory.PayloadGenerationException e) {
                return unverified(testCase, 0,
                        "Could not build an attack payload for " + target.key() + ": " + e.getMessage());
            } catch (Exception e) {
                return unverified(testCase, 0,
                        "Could not serialize an attack payload for " + target.key() + ": " + messageOf(e));
            }
        }

        DiscoveredEndpoint readSibling = endpointsByKey.get(endpointKey(HttpMethod.GET, target.spec().pathTemplate()));
        RawResponse baseline = null;
        String observationBlocker = null;
        if (readSibling == null) {
            observationBlocker = "no GET endpoint exists at " + target.spec().pathTemplate()
                    + " to observe User A's state";
        } else {
            baseline = perform(readSibling.spec(), testCase.parameterValues(), userA, null);
            if (!baseline.executed()) {
                observationBlocker = "baseline GET as User A could not be executed: " + baseline.failureReason();
            } else if (!baseline.successful()) {
                observationBlocker = "baseline GET as User A returned HTTP " + baseline.status()
                        + ", so a post-attack change could not be attributed";
            }
        }

        RawResponse attack = perform(testCase.endpoint(), testCase.parameterValues(), userB, attackBody);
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
            RawResponse followUp = perform(readSibling.spec(), testCase.parameterValues(), userA, null);
            observation = observeMutation(testCase, target, baseline, attack, followUp, attackerCanary);
        }

        ResponseSnapshot snapshot = new ResponseSnapshot(
                attack.status(), attack.body(), attack.headers(), observation);
        return verifier.verify(testCase, snapshot);
    }

    private MutationObservation observeMutation(
            TestCase testCase,
            DiscoveredEndpoint target,
            RawResponse baseline,
            RawResponse attack,
            RawResponse followUp,
            String attackerCanary) {
        if (!followUp.executed()) {
            return new MutationObservation(false, false,
                    "post-attack GET as User A could not be executed: " + followUp.failureReason());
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
            if (attackerCanary != null && followUp.body().contains(attackerCanary)) {
                return MutationObservation.changed(
                        "User A's follow-up GET contained attacker canary '" + attackerCanary
                                + "' after User B's HTTP " + attack.status() + " request"
                                + ownerCanaryEvidence(testCase));
            }
            if (attackerCanary != null) {
                if (followUp.body().isBlank()) {
                    return new MutationObservation(false, false,
                            "User A's follow-up GET returned HTTP " + followUp.status()
                                    + " with an empty body; state change could not be observed");
                }
                return MutationObservation.unchanged(
                        "User A's follow-up GET returned HTTP " + followUp.status()
                                + " without attacker canary '" + attackerCanary + "'");
            }
            if (followUp.body().equals(baseline.body())) {
                return MutationObservation.unchanged(
                        "User A's follow-up GET matched the baseline response (HTTP " + followUp.status() + ")");
            }
            return new MutationObservation(false, false,
                    "User A's follow-up GET differed from the baseline, but no attacker canary was available "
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

    private RawResponse perform(
            EndpointSpec spec,
            Map<String, String> allBindings,
            IdentityProvider identity,
            String jsonBody) {
        Object[] uriVariables = new Object[spec.pathVariables().size()];
        for (int i = 0; i < spec.pathVariables().size(); i++) {
            String name = spec.pathVariables().get(i);
            String value = allBindings.get(name);
            if (value == null || value.isBlank()) {
                return RawResponse.failure("No binding for path variable '" + name + "'");
            }
            uriVariables[i] = value;
        }

        MockHttpServletRequestBuilder request = MockMvcRequestBuilders.request(
                org.springframework.http.HttpMethod.valueOf(spec.httpMethod().name()),
                spec.pathTemplate(),
                uriVariables);
        request.accept(MediaType.APPLICATION_JSON);
        for (String queryParam : spec.queryParams()) {
            String value = allBindings.get(queryParam);
            if (value == null || value.isBlank()) {
                return RawResponse.failure("No binding for query parameter '" + queryParam + "'");
            }
            request.queryParam(queryParam, value);
        }
        if (jsonBody != null) {
            try {
                MediaType contentType = spec.requiredContentType() == null
                        ? MediaType.APPLICATION_JSON
                        : MediaType.parseMediaType(spec.requiredContentType());
                request.contentType(contentType).content(jsonBody);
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
