package io.ownercheck.spring.data;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;
import io.ownercheck.core.verify.CanaryMatcher;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.identity.IdentityProvider;
import io.ownercheck.spring.support.MockMvcRequests;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Verifies a direct {@link SeededResource} as User A before it is used to attack a
 * target. A direct seed is trusted configuration, so it must be confirmed that User A
 * can actually read the record and that the configured canary appears in the response.
 */
public final class DirectSeedVerifier {

    private static final int MAX_BODY_SNIPPET = 240;

    private final MockMvc mockMvc;
    private final IdentityProvider userA;

    public DirectSeedVerifier(MockMvc mockMvc, IdentityProvider userA) {
        this.mockMvc = Objects.requireNonNull(mockMvc, "mockMvc");
        this.userA = Objects.requireNonNull(userA, "userA");
    }

    /**
     * Performs the User A verification GET.
     *
     * @return {@code null} when the seed is verified, otherwise the exact failure reason
     */
    public String verify(SeededResource seed, DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints) {
        Objects.requireNonNull(seed, "seed");
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(allEndpoints, "allEndpoints");

        EndpointSpec readSpec = readSpecFor(target, allEndpoints);
        if (readSpec == null) {
            return "no GET endpoint exists at " + target.spec().pathTemplate()
                    + " to verify User A's seed";
        }

        Map<String, String> bindings = TestCase.resolveBindings(readSpec, seed);
        List<String> missing = TestCase.missingParameters(readSpec, bindings);
        if (!missing.isEmpty()) {
            return "GET " + readSpec.pathTemplate() + " as User A is missing seed binding(s) " + missing;
        }

        List<String> pathVariables = readSpec.pathVariables();
        Object[] uriVariables = new Object[pathVariables.size()];
        for (int i = 0; i < pathVariables.size(); i++) {
            uriVariables[i] = bindings.get(pathVariables.get(i));
        }
        String resolvedPath = resolvePath(readSpec.pathTemplate(), pathVariables, uriVariables);
        String displayPath = displayPath(resolvedPath, readSpec.queryParams(), bindings);

        MockHttpServletRequestBuilder request = MockMvcRequestBuilders.request(
                org.springframework.http.HttpMethod.GET, readSpec.pathTemplate(), uriVariables);
        MockMvcRequests.acceptJson(request);
        for (String queryParam : readSpec.queryParams()) {
            MockMvcRequests.queryParam(request, queryParam, bindings.get(queryParam));
        }

        try {
            userA.apply(request);
        } catch (RuntimeException e) {
            return "User A identity provider failed: " + messageOf(e);
        }

        MvcResult result;
        try {
            result = mockMvc.perform(request).andReturn();
        } catch (Exception e) {
            return "GET " + displayPath + " as User A could not be executed: " + messageOf(e);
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
            return "User A's GET " + displayPath + " returned HTTP " + status
                    + " instead of a 2xx response" + snippet(body);
        }
        if (body.isBlank()) {
            return "User A's GET " + displayPath + " returned HTTP " + status
                    + " with an empty body; none of the seed canaries could be verified";
        }
        if (CanaryMatcher.firstMatch(seed.canaryValues(), body) != null) {
            return null;
        }
        return "User A's GET " + displayPath + " returned HTTP " + status
                + " but did not contain any of the seed canaries " + seed.canaryValues();
    }

    /**
     * Re-reads the seed as User A when a GET is available. Returns {@code null} when
     * verification succeeds or when no GET exists, so a mutation without a sibling GET
     * can still be observed through the collection endpoint.
     */
    public String verifyIfReadable(SeededResource seed, DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints) {
        if (readSpecFor(target, allEndpoints) == null) {
            return null;
        }
        return verify(seed, target, allEndpoints);
    }

    private static EndpointSpec readSpecFor(DiscoveredEndpoint target, List<DiscoveredEndpoint> allEndpoints) {
        if (target.spec().httpMethod() == HttpMethod.GET) {
            return target.spec();
        }
        for (DiscoveredEndpoint endpoint : allEndpoints) {
            if (endpoint.spec().httpMethod() == HttpMethod.GET
                    && endpoint.spec().pathTemplate().equals(target.spec().pathTemplate())) {
                return endpoint.spec();
            }
        }
        return null;
    }

    private static String resolvePath(String template, List<String> names, Object[] values) {
        String resolved = template;
        for (int i = 0; i < names.size(); i++) {
            resolved = resolved.replace("{" + names.get(i) + "}", String.valueOf(values[i]));
        }
        return resolved;
    }

    private static String displayPath(String resolvedPath, List<String> queryParams, Map<String, String> bindings) {
        if (queryParams.isEmpty()) {
            return resolvedPath;
        }
        StringBuilder display = new StringBuilder(resolvedPath).append('?');
        for (int i = 0; i < queryParams.size(); i++) {
            String name = queryParams.get(i);
            if (i > 0) {
                display.append('&');
            }
            display.append(name).append('=').append(bindings.get(name));
        }
        return display.toString();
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
}
