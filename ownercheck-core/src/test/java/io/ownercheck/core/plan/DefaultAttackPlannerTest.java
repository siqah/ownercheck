package io.ownercheck.core.plan;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultAttackPlannerTest {

    private static final EndpointSpec GET_ORDER =
            new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
    private static final EndpointSpec PUT_ORDER =
            new EndpointSpec(HttpMethod.PUT, "/api/orders/{id}");
    private static final EndpointSpec PATCH_ORDER =
            new EndpointSpec(HttpMethod.PATCH, "/api/orders/{id}");
    private static final EndpointSpec DELETE_ORDER =
            new EndpointSpec(HttpMethod.DELETE, "/api/orders/{id}");
    private static final EndpointSpec POST_ORDER =
            new EndpointSpec(HttpMethod.POST, "/api/orders");
    private static final EndpointSpec GET_ITEM =
            new EndpointSpec(HttpMethod.GET, "/api/orders/{orderId}/items/{itemId}");

    @Test
    void plansReadOnlyChecksBeforeMutatingChecksAndNeverPlansCollectionPost() {
        List<EndpointSpec> endpoints = List.of(DELETE_ORDER, PATCH_ORDER, PUT_ORDER, POST_ORDER, GET_ORDER);
        List<SeededResource> seeds = List.of(
                seed(DELETE_ORDER, "4"),
                seed(PATCH_ORDER, "3"),
                seed(PUT_ORDER, "2"),
                seed(GET_ORDER, "1"));

        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(endpoints, seeds);

        assertEquals(4, plan.size());
        assertEquals(List.of(HttpMethod.GET, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE),
                plan.stream().map(testCase -> testCase.endpoint().httpMethod()).toList());
        assertEquals("GET /api/orders/1 as bob", plan.get(0).requestSummary());
        assertEquals("DELETE /api/orders/4 as bob", plan.get(3).requestSummary());
        assertTrue(plan.get(0).readOnly());
        assertTrue(plan.get(1).mutating());
    }

    @Test
    void doesNotPlanPostCollectionEndpoint() {
        List<TestCase> plan = new DefaultAttackPlanner().plan(
                List.of(POST_ORDER),
                List.of(new SeededResource(POST_ORDER, "alice", "9", Set.of("CANARY-X"))));

        assertTrue(plan.isEmpty());
    }

    @Test
    void plansPostTargetsThatCarryAForeignResourceId() {
        EndpointSpec cancel = new EndpointSpec(HttpMethod.POST, "/api/orders/{id}/cancel");
        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(
                List.of(cancel),
                List.of(seed(GET_ORDER, "42")));

        assertEquals(1, plan.size());
        assertEquals("POST /api/orders/42/cancel as bob", plan.get(0).requestSummary());
        assertTrue(plan.get(0).mutating());
    }

    @Test
    void plansCollectionListGetsUsingAResourceSeed() {
        EndpointSpec list = new EndpointSpec(HttpMethod.GET, "/api/orders");
        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(
                List.of(list),
                List.of(seed(GET_ORDER, "7")));

        assertEquals(1, plan.size());
        assertEquals("GET /api/orders as bob", plan.get(0).requestSummary());
    }

    @Test
    void bindsParentAndChildIdsForNestedRoute() {
        SeededResource nestedSeed = new SeededResource(
                GET_ITEM, "alice", "item-7", Set.of("CANARY-ITEM-7"), Map.of("orderId", "order-42"));

        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(List.of(GET_ITEM), List.of(nestedSeed));

        assertEquals(1, plan.size());
        TestCase testCase = plan.get(0);
        assertEquals("GET /api/orders/order-42/items/item-7 as bob", testCase.requestSummary());
        assertEquals(List.of("order-42", "item-7"), testCase.pathVariableValues());
        assertEquals(Map.of("orderId", "order-42", "itemId", "item-7"), testCase.parameterValues());
    }

    @Test
    void skipsNestedSeedWhenParentBindingIsMissing() {
        SeededResource incomplete = new SeededResource(
                GET_ITEM, "alice", "item-7", Set.of("CANARY-ITEM-7"));

        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(List.of(GET_ITEM), List.of(incomplete));

        assertTrue(plan.isEmpty());
        assertEquals(List.of("orderId"), TestCase.missingParameters(
                GET_ITEM, TestCase.resolveBindings(GET_ITEM, incomplete)));
    }

    @Test
    void reusesAPathTemplateSeedForMethodsWithoutAnExactSeed() {
        List<EndpointSpec> endpoints = List.of(PUT_ORDER, GET_ORDER);
        List<SeededResource> seeds = List.of(seed(GET_ORDER, "5"));

        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(endpoints, seeds);

        assertEquals(2, plan.size());
        assertEquals(HttpMethod.GET, plan.get(0).endpoint().httpMethod());
        assertEquals(HttpMethod.PUT, plan.get(1).endpoint().httpMethod());
        assertEquals("5", plan.get(1).resource().resourceId());
    }

    @Test
    void handlesQueryScopedCollectionRoutes() {
        EndpointSpec endpoint = new EndpointSpec(
                HttpMethod.GET, "/api/orders", List.of(), List.of("ownerId"), null);
        SeededResource seed = new SeededResource(endpoint, "alice", "42", Set.of("CANARY-42"));

        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(List.of(endpoint), List.of(seed));

        assertEquals(1, plan.size());
        assertEquals("GET /api/orders?ownerId=42 as bob", plan.get(0).requestSummary());
        assertEquals(Map.of("ownerId", "42"), plan.get(0).queryParameters());
    }

    @Test
    void preservesDiscoveryOrderWithinTheSameMethodPriority() {
        EndpointSpec first = new EndpointSpec(HttpMethod.GET, "/api/a/{id}");
        EndpointSpec second = new EndpointSpec(HttpMethod.GET, "/api/b/{id}");
        List<EndpointSpec> endpoints = new ArrayList<>(List.of(first, second));
        List<SeededResource> seeds = List.of(seed(second, "2"), seed(first, "1"));

        List<TestCase> plan = new DefaultAttackPlanner("bob").plan(endpoints, seeds);

        assertEquals(List.of("/api/a/{id}", "/api/b/{id}"),
                plan.stream().map(testCase -> testCase.endpoint().pathTemplate()).toList());
        assertFalse(plan.isEmpty());
    }

    private static SeededResource seed(EndpointSpec endpoint, String id) {
        return new SeededResource(endpoint, "alice", id, Set.of("CANARY-" + id));
    }
}
