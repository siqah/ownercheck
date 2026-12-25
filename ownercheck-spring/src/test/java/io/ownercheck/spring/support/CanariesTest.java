package io.ownercheck.spring.support;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CanariesTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void ownerAndAttackerCanariesUseDistinctPrefixesAndAreUnique() {
        Set<String> owners = new HashSet<>();
        Set<String> attackers = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            String owner = Canaries.ownerCanary();
            String attacker = Canaries.attackerCanary();
            assertTrue(owner.startsWith(Canaries.OWNER_PREFIX), owner);
            assertTrue(attacker.startsWith(Canaries.ATTACKER_PREFIX), attacker);
            assertTrue(owner.length() > Canaries.OWNER_PREFIX.length());
            assertTrue(attacker.length() > Canaries.ATTACKER_PREFIX.length());
            owners.add(owner);
            attackers.add(attacker);
        }
        assertEquals(50, owners.size());
        assertEquals(50, attackers.size());
        assertTrue(owners.stream().noneMatch(attackers::contains));
    }

    @Test
    void recognizesExplicitlyMarkedCanaryStrings() {
        assertTrue(Canaries.looksLikeCanary("CANARY-123"));
        assertTrue(Canaries.looksLikeCanary("my-canary-value"));
        assertTrue(Canaries.looksLikeCanary("OC-CANARY-abc"));
        assertTrue(Canaries.looksLikeCanary("OC-anything"));
    }

    @Test
    void ignoresBlankAndUnmarkedStrings() {
        assertFalse(Canaries.looksLikeCanary(null));
        assertFalse(Canaries.looksLikeCanary(""));
        assertFalse(Canaries.looksLikeCanary("   "));
        assertFalse(Canaries.looksLikeCanary("alice"));
        assertFalse(Canaries.looksLikeCanary("oc-lowercase-prefix"));
        assertFalse(Canaries.looksLikeCanary("12345"));
    }

    @Test
    void detectInFindsMarkedStringsRecursivelyAndDeduplicatesThem() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("name", "OC-CANARY-root");
        payload.put("count", 42);
        payload.put("nested", Map.of("note", "please-CANARY-nested", "owner", "alice"));
        payload.put("items", List.of(
                Map.of("label", "OC-CANARY-root"),
                Map.of("label", "OC-ITEM-2"),
                "not marked"));
        payload.put("flag", true);
        payload.put("empty", null);

        Set<String> found = Canaries.detectIn(payload, objectMapper);

        assertEquals(Set.of("OC-CANARY-root", "please-CANARY-nested", "OC-ITEM-2"), found);
    }

    @Test
    void detectInReturnsEmptySetWhenNothingIsMarked() {
        Map<String, Object> payload = Map.of(
                "name", "Alice",
                "address", Map.of("city", "Berlin"),
                "tags", List.of("regular", "values"));

        assertEquals(Set.of(), Canaries.detectIn(payload, objectMapper));
        assertEquals(Set.of(), Canaries.detectIn(new Object(), objectMapper));
    }

    @Test
    void detectInReturnsEmptySetWhenPayloadCannotBeSerialized() {
        Object selfReferencing = new Object() {
            @SuppressWarnings("unused")
            public Object getSelf() {
                return this;
            }
        };

        assertEquals(Set.of(), Canaries.detectIn(selfReferencing, objectMapper));
    }

    @Test
    void detectInFindsCanariesInsideTopLevelStringsAndLists() {
        assertEquals(Set.of("OC-STRING"), Canaries.detectIn("OC-STRING", objectMapper));
        assertEquals(Set.of("CANARY-ONE", "OC-TWO"),
                Canaries.detectIn(List.of("CANARY-ONE", Map.of("deep", "OC-TWO")), objectMapper));
    }

    @Test
    void detectInStopsAtTheMaximumScanDepth() {
        Map<String, Object> nested = new LinkedHashMap<>();
        nested.put("leaf", "OC-TOO-DEEP");
        for (int i = 0; i < Canaries.MAX_SCAN_DEPTH + 2; i++) {
            Map<String, Object> parent = new LinkedHashMap<>();
            parent.put("child", nested);
            nested = parent;
        }

        assertEquals(Set.of(), Canaries.detectIn(nested, objectMapper));
        assertEquals(Set.of("OC-SHALLOW"), Canaries.detectIn(Map.of("name", "OC-SHALLOW"), objectMapper));
    }
}
