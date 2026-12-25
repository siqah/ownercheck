package io.ownercheck.spring.attack;

import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.spring.attack.AttackBodyRegistry.AttackBody;
import io.ownercheck.spring.attack.AttackBodyRegistry.AttackBodySupplierException;
import io.ownercheck.spring.attack.AttackBodyRegistry.BodyKey;
import io.ownercheck.spring.junit.OwnerAttack;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackBodyRegistryTest {

    @Test
    void registersAcceptedMutationMethodsWithNormalizedPaths() {
        AttackBodyRegistry registry = new AttackBodyRegistry();
        registry.register(HttpMethod.PUT, "api/orders/", () -> Map.of("note", "PUT"), "manual");
        registry.register(HttpMethod.PATCH, "/api/orders/{id}/", () -> Map.of("note", "PATCH"), "manual");
        registry.register(HttpMethod.DELETE, "/api/orders/{id}", () -> Map.of("note", "DELETE"), "manual");

        AttackBody put = registry.bodyFor(HttpMethod.PUT, "/api/orders").orElseThrow();
        assertEquals(Map.of("note", "PUT"), put.bodySupplier().get());
        assertEquals("manual", put.origin());
        assertTrue(registry.bodyFor(HttpMethod.PATCH, "/api/orders/{id}").isPresent());
        assertTrue(registry.bodyFor(HttpMethod.DELETE, "/api/orders/{id}").isPresent());
        assertTrue(registry.bodyFor(HttpMethod.PUT, "/api/orders/{id}").isEmpty());
        assertTrue(registry.bodyFor(HttpMethod.POST, "/api/orders").isEmpty());
    }

    @Test
    void replacesEarlierRegistrationForTheSameKey() {
        AttackBodyRegistry registry = new AttackBodyRegistry();
        registry.register(HttpMethod.PUT, "/api/orders/{id}", () -> "first", "first");
        registry.register(HttpMethod.PUT, "/api/orders/{id}/", () -> "second", "second");

        AttackBody body = registry.bodyFor(HttpMethod.PUT, "/api/orders/{id}").orElseThrow();
        assertEquals("second", body.bodySupplier().get());
        assertEquals("second", body.origin());
    }

    @Test
    void rejectsNonMutationMethodsAndInvalidArguments() {
        AttackBodyRegistry registry = new AttackBodyRegistry();
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> registry.register(HttpMethod.GET, "/api/orders/{id}", Map::of, "manual"));
        assertTrue(error.getMessage().contains("POST, PUT, PATCH, or DELETE"), error.getMessage());
        registry.register(HttpMethod.POST, "/api/orders/{id}", Map::of, "manual");
        assertTrue(registry.bodyFor(HttpMethod.POST, "/api/orders/{id}").isPresent());
        assertThrows(NullPointerException.class, () -> registry.register(null, "/api/orders/{id}", Map::of, "manual"));
        assertThrows(NullPointerException.class,
                () -> registry.register(HttpMethod.PUT, "/api/orders/{id}", null, "manual"));
        assertThrows(NullPointerException.class,
                () -> registry.register(HttpMethod.PUT, "/api/orders/{id}", Map::of, null));
        assertThrows(IllegalArgumentException.class,
                () -> registry.register(HttpMethod.PUT, "  ", Map::of, "manual"));
        assertThrows(NullPointerException.class,
                () -> registry.register(HttpMethod.PUT, null, Map::of, "manual"));
        assertThrows(NullPointerException.class, () -> registry.bodyFor(null, "/api/orders/{id}"));
        assertThrows(NullPointerException.class, () -> registry.bodyFor(HttpMethod.PUT, null));
    }

    @Test
    void registersOwnerAttackHelpersLazilyAndWalksSuperclasses() {
        AttackBodyRegistry registry = new AttackBodyRegistry();
        Helper.SubHelper helper = new Helper.SubHelper();
        registry.registerFrom(helper);

        AttackBody body = registry.bodyFor(HttpMethod.PUT, "/api/orders/{id}").orElseThrow();
        assertEquals(0, helper.invocations);
        assertEquals(Map.of("note", "CANARY-HELPER"), body.bodySupplier().get());
        assertEquals(1, helper.invocations);
        assertEquals("@OwnerAttack SubHelper.helperBody()", body.origin());

        AttackBody patch = registry.bodyFor(HttpMethod.PATCH, "/api/orders/{id}").orElseThrow();
        assertEquals(Map.of("note", "CANARY-PATCH"), patch.bodySupplier().get());
        assertEquals("@OwnerAttack SubHelper.subPatch()", patch.origin());
    }

    @Test
    void existingRegistrationWinsOverOwnerAttackAnnotation() {
        AttackBodyRegistry registry = new AttackBodyRegistry();
        registry.register(HttpMethod.PUT, "/api/orders/{id}/", () -> Map.of("note", "CANARY-EXPLICIT"), "manual");
        Helper helper = new Helper();
        registry.registerFrom(helper);

        AttackBody body = registry.bodyFor(HttpMethod.PUT, "/api/orders/{id}").orElseThrow();
        assertEquals("manual", body.origin());
        assertEquals(0, helper.invocations);
        assertEquals(Map.of("note", "CANARY-EXPLICIT"), body.bodySupplier().get());
    }

    @Test
    void rejectsInvalidOwnerAttackSignatures() {
        AttackBodyRegistry registry = new AttackBodyRegistry();

        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new NonMutationFixture()));
        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new InvalidMethodFixture()));
        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new StaticMethodFixture()));
        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new ParameterizedMethodFixture()));
        assertThrows(IllegalArgumentException.class, () -> registry.registerFrom(new BlankEndpointFixture()));
    }

    @Test
    void wrapsOwnerAttackSupplierFailures() {
        AttackBodyRegistry registry = new AttackBodyRegistry();
        registry.registerFrom(new ThrowingFixture());
        AttackBody body = registry.bodyFor(HttpMethod.PUT, "/api/orders/{id}").orElseThrow();

        AttackBodySupplierException error =
                assertThrows(AttackBodySupplierException.class, () -> body.bodySupplier().get());
        assertTrue(error.getMessage().contains("ThrowingFixture.boom()"), error.getMessage());
        assertTrue(error.getCause() instanceof IllegalStateException);
        assertEquals("boom", error.getCause().getMessage());
    }

    @Test
    void bodyKeyRequiresMethodAndPath() {
        assertThrows(NullPointerException.class, () -> new BodyKey(null, "/api/orders/{id}"));
        assertThrows(NullPointerException.class, () -> new BodyKey(HttpMethod.PUT, null));
        assertEquals(new BodyKey(HttpMethod.PUT, "/api/orders/{id}"), new BodyKey(HttpMethod.PUT, "/api/orders/{id}"));
    }

    // --- fixtures -----------------------------------------------------------------------

    static class Helper {
        int invocations;

        @OwnerAttack(endpoint = "/api/orders/{id}", method = "PUT")
        private Object helperBody() {
            invocations++;
            return Map.of("note", "CANARY-HELPER");
        }

        static class SubHelper extends Helper {
            @OwnerAttack(endpoint = "api/orders/{id}/", method = "patch")
            private Object subPatch() {
                return Map.of("note", "CANARY-PATCH");
            }
        }
    }

    static class NonMutationFixture {
        @OwnerAttack(endpoint = "/api/orders/{id}", method = "GET")
        Object body() {
            return Map.of("note", "CANARY-NOPE");
        }
    }

    static class InvalidMethodFixture {
        @OwnerAttack(endpoint = "/api/orders/{id}", method = "SEND")
        Object body() {
            return Map.of("note", "CANARY-NOPE");
        }
    }

    static class StaticMethodFixture {
        @OwnerAttack(endpoint = "/api/orders/{id}", method = "PUT")
        static Object body() {
            return Map.of("note", "CANARY-STATIC");
        }
    }

    static class ParameterizedMethodFixture {
        @OwnerAttack(endpoint = "/api/orders/{id}", method = "PUT")
        Object body(String ignored) {
            return Map.of("note", "CANARY-PARAM");
        }
    }

    static class BlankEndpointFixture {
        @OwnerAttack(endpoint = "   ", method = "PUT")
        Object body() {
            return Map.of("note", "CANARY-BLANK");
        }
    }

    static class ThrowingFixture {
        @OwnerAttack(endpoint = "/api/orders/{id}", method = "PUT")
        Object boom() {
            throw new IllegalStateException("boom");
        }
    }
}
