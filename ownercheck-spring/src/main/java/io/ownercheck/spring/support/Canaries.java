package io.ownercheck.spring.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Creates and recognizes unique marker values used as leak evidence. */
public final class Canaries {

    public static final String OWNER_PREFIX = "OC-CANARY-";
    public static final String ATTACKER_PREFIX = "OC-ATTACK-";
    static final int MAX_SCAN_DEPTH = 32;

    private Canaries() {
    }

    public static String ownerCanary() {
        return OWNER_PREFIX + randomSuffix();
    }

    public static String attackerCanary() {
        return ATTACKER_PREFIX + randomSuffix();
    }

    /**
     * True when a payload string is explicitly marked as a canary. Developers mark
     * values by including {@code CANARY} (case-insensitive) or starting with {@code OC-}.
     */
    public static boolean looksLikeCanary(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        return value.toUpperCase(Locale.ROOT).contains("CANARY") || value.startsWith("OC-");
    }

    /**
     * Recursively scans a JSON-serializable payload for textual values that look like
     * canaries. Used by Tier 1 explicit seeds where the caller did not pass a canary set.
     */
    public static Set<String> detectIn(Object payload, ObjectMapper objectMapper) {
        JsonNode root;
        try {
            root = objectMapper.valueToTree(payload);
        } catch (IllegalArgumentException e) {
            return Set.of();
        }
        Set<String> found = new LinkedHashSet<>();
        collect(root, found, 0);
        return Set.copyOf(found);
    }

    private static void collect(JsonNode node, Set<String> found, int depth) {
        if (node == null || depth > MAX_SCAN_DEPTH) {
            return;
        }
        if (node.isTextual()) {
            String text = node.asText();
            if (looksLikeCanary(text)) {
                found.add(text);
            }
            return;
        }
        if (node.isContainerNode()) {
            node.elements().forEachRemaining(child -> collect(child, found, depth + 1));
        }
    }

    private static String randomSuffix() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 12);
    }
}
