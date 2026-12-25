package io.ownercheck.core.plan;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Default planner: one test per matching seed and endpoint, read-only checks first.
 *
 * <p>Ordering is stable: all {@code GET} checks run first, then {@code PUT},
 * {@code PATCH}, and {@code DELETE}. Within the same method, discovery order is
 * preserved. {@code POST} endpoints are collection/creator endpoints and are never
 * planned as targets.</p>
 */
public final class DefaultAttackPlanner implements AttackPlanner {

    public static final String DEFAULT_ACTING_USER = "user-b";

    private final String actingUserId;

    public DefaultAttackPlanner() {
        this(DEFAULT_ACTING_USER);
    }

    public DefaultAttackPlanner(String actingUserId) {
        if (actingUserId == null || actingUserId.isBlank()) {
            throw new IllegalArgumentException("actingUserId must not be blank");
        }
        this.actingUserId = actingUserId;
    }

    @Override
    public List<TestCase> plan(List<EndpointSpec> endpoints, List<SeededResource> seeds) {
        Objects.requireNonNull(endpoints, "endpoints");
        Objects.requireNonNull(seeds, "seeds");

        List<TestCase> planned = new ArrayList<>();
        for (EndpointSpec endpoint : endpoints) {
            if (!isTargetMethod(endpoint.httpMethod())) {
                continue;
            }
            for (SeededResource seed : matchingSeeds(endpoint, seeds)) {
                Map<String, String> bindings = TestCase.resolveBindings(endpoint, seed);
                if (!TestCase.missingParameters(endpoint, bindings).isEmpty()) {
                    continue;
                }
                planned.add(new TestCase(endpoint, seed, actingUserId, bindings));
            }
        }

        // List.sort is stable, so equal-priority cases keep discovery/seed order.
        planned.sort(Comparator.comparingInt(testCase -> methodPriority(testCase.endpoint().httpMethod())));
        return List.copyOf(planned);
    }

    /**
     * Seeds whose endpoint is exactly the target win. If there is no exact match,
     * seeds for the same path template (for example a seed declared for GET while
     * planning PUT) are reused.
     */
    private static List<SeededResource> matchingSeeds(EndpointSpec endpoint, List<SeededResource> seeds) {
        List<SeededResource> exact = seeds.stream()
                .filter(seed -> seed.endpoint().equals(endpoint))
                .toList();
        if (!exact.isEmpty()) {
            return exact;
        }
        return seeds.stream()
                .filter(seed -> seed.endpoint().pathTemplate().equals(endpoint.pathTemplate()))
                .toList();
    }

    private static boolean isTargetMethod(HttpMethod method) {
        return method == HttpMethod.GET
                || method == HttpMethod.PUT
                || method == HttpMethod.PATCH
                || method == HttpMethod.DELETE;
    }

    private static int methodPriority(HttpMethod method) {
        return switch (method) {
            case GET -> 0;
            case PUT -> 1;
            case PATCH -> 2;
            case DELETE -> 3;
            case POST -> 4;
        };
    }
}
