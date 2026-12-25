package io.ownercheck.spring.data;

import io.ownercheck.spring.data.IdExtractionConfig.TargetConfig;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdExtractionConfigTest {

    @Test
    void defaultsToNoExplicitPathAndNoBindings() {
        TargetConfig config = new IdExtractionConfig().forTarget("/api/orders/{id}");

        assertNull(config.explicitIdPath());
        assertTrue(config.bindings().isEmpty());
        assertFalse(config.hasBindings());
    }

    @Test
    void globalPathIsTrimmedAndAppliesToAllTargets() {
        IdExtractionConfig config = new IdExtractionConfig().defaultIdPath("  data.item.id  ");

        assertEquals("data.item.id", config.forTarget("/api/orders/{id}").explicitIdPath());
        assertEquals("data.item.id", config.forTarget("api/orders/").explicitIdPath());
    }

    @Test
    void perTargetPathOverridesGlobalPathAfterNormalization() {
        IdExtractionConfig config = new IdExtractionConfig()
                .defaultIdPath("data.default.id")
                .idPath("api/orders/{id}/", "data.order.id");

        assertEquals("data.order.id", config.forTarget("/api/orders/{id}").explicitIdPath());
        assertEquals("data.default.id", config.forTarget("/api/orders/{id}/items/{itemId}").explicitIdPath());
    }

    @Test
    void bindingsAreNormalizedCopiedInOrderAndReplaceEarlierRegistration() {
        Map<String, String> first = new LinkedHashMap<>();
        first.put("tenantId", "data.tenant.id");
        first.put("reportId", " data.report.id ");
        IdExtractionConfig config = new IdExtractionConfig().bindings("api/reports/{reportId}/", first);
        first.put("tenantId", "changed");

        TargetConfig stored = config.forTarget("/api/reports/{reportId}");
        assertTrue(stored.hasBindings());
        assertEquals(java.util.List.of("tenantId", "reportId"), java.util.List.copyOf(stored.bindings().keySet()));
        assertEquals("data.tenant.id", stored.bindings().get("tenantId"));
        assertEquals("data.report.id", stored.bindings().get("reportId"));
        assertThrows(UnsupportedOperationException.class, () -> stored.bindings().put("x", "y"));

        config.bindings("/api/reports/{reportId}", Map.of("reportId", "data.other.id"));
        assertEquals(Map.of("reportId", "data.other.id"), config.forTarget("/api/reports/{reportId}").bindings());
        assertFalse(config.forTarget("/api/other/{id}").hasBindings());
    }

    @Test
    void targetConfigCopiesBindingsAndHandlesNull() {
        Map<String, String> source = new LinkedHashMap<>();
        source.put("id", "data.id");
        TargetConfig config = new TargetConfig("data.id", source);
        source.put("extra", "data.extra");

        assertEquals(Map.of("id", "data.id"), config.bindings());
        assertTrue(new TargetConfig(null, null).bindings().isEmpty());
    }

    @Test
    void rejectsInvalidConfiguration() {
        IdExtractionConfig config = new IdExtractionConfig();

        assertThrows(NullPointerException.class, () -> config.defaultIdPath(null));
        assertThrows(IllegalArgumentException.class, () -> config.defaultIdPath("   "));
        assertThrows(IllegalArgumentException.class, () -> config.defaultIdPath("data.]"));
        assertThrows(NullPointerException.class, () -> config.idPath(null, "data.id"));
        assertThrows(IllegalArgumentException.class, () -> config.idPath("   ", "data.id"));
        assertThrows(NullPointerException.class, () -> config.idPath("/api/orders/{id}", null));
        assertThrows(IllegalArgumentException.class, () -> config.idPath("/api/orders/{id}", "data[id]"));
        assertThrows(NullPointerException.class, () -> config.bindings(null, Map.of("id", "data.id")));
        assertThrows(IllegalArgumentException.class, () -> config.bindings("  ", Map.of("id", "data.id")));
        assertThrows(NullPointerException.class, () -> config.bindings("/api/orders/{id}", null));
        assertThrows(IllegalArgumentException.class, () -> config.bindings("/api/orders/{id}", Map.of()));
        assertThrows(IllegalArgumentException.class, () -> config.bindings("/api/orders/{id}", Map.of(" ", "data.id")));
        assertThrows(IllegalArgumentException.class, () -> config.bindings("/api/orders/{id}", java.util.Collections.singletonMap(null, "data.id")));
        assertThrows(NullPointerException.class, () -> config.bindings("/api/orders/{id}", java.util.Collections.singletonMap("id", null)));
        assertThrows(IllegalArgumentException.class, () -> config.bindings("/api/orders/{id}", Map.of("id", " ")));
        assertThrows(NullPointerException.class, () -> config.forTarget(null));
    }
}
