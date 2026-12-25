package io.ownercheck.spring.data;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.spring.data.SeedRegistry.RecipeKey;
import io.ownercheck.spring.data.SeedRegistry.SeedRecipe;
import io.ownercheck.spring.data.SeedRegistry.SeedSupplierException;
import io.ownercheck.spring.junit.OwnerSeed;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SeedRegistryTest {

    @Test
    void registersRecipesWithNormalizedPaths() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerRecipe(HttpMethod.POST, "api/orders/", () -> Map.of("name", "CANARY-1"));

        SeedRecipe recipe = registry.recipe(HttpMethod.POST, "/api/orders").orElseThrow();

        assertEquals(Map.of("name", "CANARY-1"), recipe.payloadSupplier().get());
        assertEquals("explicit seed recipe", recipe.origin());
        assertNull(recipe.canaryValues());
        assertTrue(registry.recipe(HttpMethod.GET, "/api/orders").isEmpty());
        assertTrue(registry.recipe(HttpMethod.POST, "/api/other").isEmpty());
    }

    @Test
    void storesExplicitCanaryValuesAndTreatsEmptySetAsAutoDetect() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerRecipe(HttpMethod.POST, "/api/a", Map::of, Set.of("OWNER-X"), "manual");
        registry.registerRecipe(HttpMethod.POST, "/api/b", Map::of, Set.of(), "manual");

        assertEquals(Set.of("OWNER-X"), registry.recipe(HttpMethod.POST, "/api/a").orElseThrow().canaryValues());
        assertEquals("manual", registry.recipe(HttpMethod.POST, "/api/a").orElseThrow().origin());
        assertNull(registry.recipe(HttpMethod.POST, "/api/b").orElseThrow().canaryValues());
    }

    @Test
    void rejectsRecipesThatDoNotCreateWithPost() {
        SeedRegistry registry = new SeedRegistry();

        for (HttpMethod method : HttpMethod.values()) {
            if (method == HttpMethod.POST) {
                continue;
            }
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> registry.registerRecipe(method, "/api/items", Map::of));
            assertTrue(error.getMessage().contains("POST"), error.getMessage());
        }
        assertThrows(NullPointerException.class, () -> registry.registerRecipe(null, "/api/items", Map::of));
        assertThrows(NullPointerException.class, () -> registry.registerRecipe(HttpMethod.POST, "/api/items", null));
    }

    @Test
    void rejectsBlankPaths() {
        SeedRegistry registry = new SeedRegistry();
        assertThrows(IllegalArgumentException.class, () -> registry.registerRecipe(HttpMethod.POST, "  ", Map::of));
        assertThrows(NullPointerException.class, () -> registry.registerRecipe(HttpMethod.POST, null, Map::of));
    }

    @Test
    void registersPayloadRecipesFromOwnerSeedAnnotationsAndInvokesLazily() {
        SeedRegistry registry = new SeedRegistry();
        PayloadFixture fixture = new PayloadFixture();
        registry.registerFrom(fixture);

        SeedRecipe recipe = registry.recipe(HttpMethod.POST, "/api/orders").orElseThrow();

        assertEquals(0, fixture.invocations);
        assertEquals(Map.of("label", "CANARY-ANNOTATED"), recipe.payloadSupplier().get());
        assertEquals(1, fixture.invocations);
        assertNull(recipe.canaryValues());
        assertEquals("@OwnerSeed PayloadFixture.annotatedPayload", recipe.origin());
    }

    @Test
    void walksSuperclassesForOwnerSeedMethods() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerFrom(new PayloadFixture.SubFixture());

        assertTrue(registry.recipe(HttpMethod.POST, "/api/orders").isPresent());
        assertTrue(registry.recipe(HttpMethod.POST, "/api/sub").isPresent());
        assertTrue(registry.directSeedFor(new EndpointSpec(HttpMethod.GET, "/api/sub/{id}")).isPresent());
    }

    @Test
    void explicitRecipeWinsOverOwnerSeedAnnotation() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerRecipe(HttpMethod.POST, "/api/orders/", () -> Map.of("label", "CANARY-EXPLICIT"));
        registry.registerFrom(new PayloadFixture());

        SeedRecipe recipe = registry.recipe(HttpMethod.POST, "/api/orders").orElseThrow();

        assertEquals("explicit seed recipe", recipe.origin());
        assertEquals(Map.of("label", "CANARY-EXPLICIT"), recipe.payloadSupplier().get());
    }

    @Test
    void registersDirectSeedsFromOwnerSeedMethodsUsingTheResourcesOwnEndpoint() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerFrom(new PayloadFixture());

        SeededResource seed = registry.directSeedFor(new EndpointSpec(HttpMethod.GET, "/api/direct/{id}"))
                .orElseThrow();

        assertEquals("alice", seed.ownerId());
        assertEquals("900", seed.resourceId());
        assertEquals(Set.of("CANARY-DIRECT"), seed.canaryValues());
        // The annotation endpoint metadata describes the helper, not the target.
        assertTrue(registry.recipe(HttpMethod.POST, "/api/ignored-annotation-endpoint").isEmpty());
        assertTrue(registry.directSeedFor(new EndpointSpec(HttpMethod.GET, "/api/other/{id}")).isEmpty());
        assertTrue(registry.directSeedFor(new EndpointSpec(HttpMethod.DELETE, "/api/direct/{id}")).isEmpty());
    }

    @Test
    void explicitDirectSeedWinsOverOwnerSeedAnnotation() {
        SeedRegistry registry = new SeedRegistry();
        EndpointSpec target = new EndpointSpec(HttpMethod.GET, "/api/direct/{id}");
        SeededResource explicit = new SeededResource(target, "alice", "explicit-id", Set.of("CANARY-EXPLICIT"));
        registry.registerDirectSeed(explicit);
        registry.registerFrom(new PayloadFixture());

        assertSame(explicit, registry.directSeedFor(target).orElseThrow());
    }

    @Test
    void directSeedLookupNormalizesTrailingSlashes() {
        SeedRegistry registry = new SeedRegistry();
        SeededResource seed = new SeededResource(
                new EndpointSpec(HttpMethod.GET, "/api/direct/{id}"), "alice", "1", Set.of("CANARY-A"));
        registry.registerDirectSeed(seed);

        assertSame(seed, registry.directSeedFor(new EndpointSpec(HttpMethod.GET, "/api/direct/{id}/")).orElseThrow());
        assertTrue(registry.directSeedFor(new EndpointSpec(HttpMethod.GET, "/api/direct/{id}/items")).isEmpty());
    }

    @Test
    void rejectsNonPostPayloadAnnotations() {
        SeedRegistry registry = new SeedRegistry();
        IllegalArgumentException error =
                assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new NonPostPayloadFixture()));
        assertTrue(error.getMessage().contains("POST"), error.getMessage());
    }

    @Test
    void rejectsInvalidOwnerSeedSignatures() {
        SeedRegistry registry = new SeedRegistry();

        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new StaticMethodFixture()));
        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new ParameterizedMethodFixture()));
        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new InvalidMethodFixture()));

        IllegalArgumentException nullDirect = assertThrows(IllegalArgumentException.class,
                () -> registry.registerFrom(new NullDirectSeedFixture()));
        assertTrue(nullDirect.getMessage().contains("null SeededResource"), nullDirect.getMessage());
    }

    @Test
    void wrapsSupplierFailuresFromOwnerSeedMethods() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerFrom(new ThrowingFixture());
        SeedRecipe recipe = registry.recipe(HttpMethod.POST, "/api/orders").orElseThrow();

        SeedSupplierException error = assertThrows(SeedSupplierException.class, () -> recipe.payloadSupplier().get());
        assertTrue(error.getMessage().contains("ThrowingFixture.boom()"), error.getMessage());
        assertTrue(error.getCause() instanceof IllegalStateException);
        assertEquals("boom", error.getCause().getMessage());
    }

    @Test
    void registersCreatorQueryValuesWithNormalizedPaths() {
        SeedRegistry registry = new SeedRegistry();
        registry.registerQuery(HttpMethod.POST, "api/orders/", Map.of("tenantId", "acme", "priority", "1"));

        assertEquals(Map.of("tenantId", "acme", "priority", "1"),
                registry.queryFor(HttpMethod.POST, "/api/orders").orElseThrow());
        assertTrue(registry.queryFor(HttpMethod.GET, "/api/orders").isEmpty());
        assertTrue(registry.queryFor(HttpMethod.POST, "/api/other").isEmpty());
    }

    @Test
    void rejectsInvalidSeedQueryRegistrations() {
        SeedRegistry registry = new SeedRegistry();

        for (HttpMethod method : HttpMethod.values()) {
            if (method == HttpMethod.POST) {
                continue;
            }
            IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                    () -> registry.registerQuery(method, "/api/items", Map.of("tenantId", "acme")));
            assertTrue(error.getMessage().contains("POST"), error.getMessage());
        }
        assertThrows(NullPointerException.class,
                () -> registry.registerQuery(null, "/api/items", Map.of("tenantId", "acme")));
        assertThrows(NullPointerException.class,
                () -> registry.registerQuery(HttpMethod.POST, "/api/items", null));
        assertThrows(IllegalArgumentException.class,
                () -> registry.registerQuery(HttpMethod.POST, "/api/items", Map.of(" ", "acme")));
        assertThrows(IllegalArgumentException.class,
                () -> registry.registerQuery(HttpMethod.POST, "/api/items", Map.of("tenantId", " ")));
    }

    @Test
    void parsesOwnerSeedQueryAttributeValuesAndExplicitConfigurationWins() {
        SeedRegistry annotated = new SeedRegistry();
        annotated.registerFrom(new QueryPayloadFixture());

        Map<String, String> parsed = annotated.queryFor(HttpMethod.POST, "/api/orders").orElseThrow();
        assertEquals(Map.of("tenantId", "acme", "scope", "team=a"), parsed);

        SeedRegistry explicit = new SeedRegistry();
        explicit.registerQuery(HttpMethod.POST, "/api/orders/", Map.of("tenantId", "explicit"));
        explicit.registerFrom(new QueryPayloadFixture());

        assertEquals(Map.of("tenantId", "explicit"),
                explicit.queryFor(HttpMethod.POST, "/api/orders").orElseThrow());
    }

    @Test
    void rejectsMalformedOwnerSeedQueryEntries() {
        SeedRegistry registry = new SeedRegistry();

        IllegalArgumentException missingSeparator = assertThrows(IllegalArgumentException.class,
                () -> registry.registerFrom(new MissingSeparatorQueryFixture()));
        assertTrue(missingSeparator.getMessage().contains("name=value"), missingSeparator.getMessage());

        IllegalArgumentException blankValue = assertThrows(IllegalArgumentException.class,
                () -> registry.registerFrom(new BlankValueQueryFixture()));
        assertTrue(blankValue.getMessage().contains("non-blank"), blankValue.getMessage());

        IllegalArgumentException duplicate = assertThrows(IllegalArgumentException.class,
                () -> registry.registerFrom(new QueryPayloadFixture.DuplicateQueryFixture()));
        assertTrue(duplicate.getMessage().contains("duplicate query parameter"), duplicate.getMessage());
    }

    @Test
    void recipeKeyRequiresBothMethodAndPath() {
        assertThrows(NullPointerException.class, () -> new RecipeKey(null, "/api/orders"));
        assertThrows(NullPointerException.class, () -> new RecipeKey(HttpMethod.POST, null));
        assertEquals(new RecipeKey(HttpMethod.POST, "/api/orders"),
                new RecipeKey(HttpMethod.POST, "/api/orders"));
    }

    // --- fixtures -----------------------------------------------------------------------

    static class PayloadFixture {
        int invocations;

        @OwnerSeed(endpoint = "/api/orders")
        private Object annotatedPayload() {
            invocations++;
            return Map.of("label", "CANARY-ANNOTATED");
        }

        @OwnerSeed(endpoint = "/api/ignored-annotation-endpoint")
        private SeededResource directSeed() {
            return new SeededResource(
                    new EndpointSpec(HttpMethod.GET, "/api/direct/{id}"),
                    "alice",
                    "900",
                    Set.of("CANARY-DIRECT"));
        }

        static class SubFixture extends PayloadFixture {
            @OwnerSeed(endpoint = "api/sub/")
            private Object subPayload() {
                return Map.of("label", "CANARY-SUB");
            }

            @OwnerSeed(endpoint = "/api/irrelevant")
            private SeededResource subSeed() {
                return new SeededResource(
                        new EndpointSpec(HttpMethod.GET, "/api/sub/{id}"),
                        "alice",
                        "7",
                        Set.of("CANARY-SUB-DIRECT"));
            }
        }
    }

    static class NonPostPayloadFixture {
        @OwnerSeed(endpoint = "/api/orders", method = "GET")
        Object payload() {
            return Map.of("label", "CANARY-NOPE");
        }
    }

    static class StaticMethodFixture {
        @OwnerSeed(endpoint = "/api/orders")
        static Object payload() {
            return Map.of("label", "CANARY-STATIC");
        }
    }

    static class ParameterizedMethodFixture {
        @OwnerSeed(endpoint = "/api/orders")
        Object payload(String ignored) {
            return Map.of("label", "CANARY-PARAM");
        }
    }

    static class InvalidMethodFixture {
        @OwnerSeed(endpoint = "/api/orders", method = "SEND")
        Object payload() {
            return Map.of("label", "CANARY-BAD-METHOD");
        }
    }

    static class NullDirectSeedFixture {
        @OwnerSeed(endpoint = "/api/orders")
        SeededResource seed() {
            return null;
        }
    }

    static class ThrowingFixture {
        @OwnerSeed(endpoint = "/api/orders")
        Object boom() {
            throw new IllegalStateException("boom");
        }
    }

    static class QueryPayloadFixture {
        @OwnerSeed(endpoint = "/api/orders", query = {"tenantId=acme", "scope=team=a"})
        Object payload() {
            return Map.of("label", "CANARY-QUERY");
        }

        static class DuplicateQueryFixture {
            @OwnerSeed(endpoint = "/api/orders", query = {"tenantId=one", "tenantId=two"})
            Object payload() {
                return Map.of("label", "CANARY-QUERY");
            }
        }
    }

    static class MissingSeparatorQueryFixture {
        @OwnerSeed(endpoint = "/api/orders", query = {"tenantId"})
        Object payload() {
            return Map.of("label", "CANARY-QUERY");
        }
    }

    static class BlankValueQueryFixture {
        @OwnerSeed(endpoint = "/api/orders", query = {"tenantId="})
        Object payload() {
            return Map.of("label", "CANARY-QUERY");
        }
    }
}
