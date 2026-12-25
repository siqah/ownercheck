package io.ownercheck.spring.attack;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/** JSON helpers for injecting foreign ids and diffing owner representations. */
final class JsonBodies {

    private static final int MAX_DEPTH = 32;
    private static final Set<String> IGNORED_DIFF_FIELDS = Set.of(
            "updatedAt", "updated_at", "modifiedAt", "modified_at", "timestamp", "etag", "version");

    private JsonBodies() {
    }

    static String injectIds(String json, Map<String, String> bindings, ObjectMapper mapper) {
        if (json == null || json.isBlank() || bindings == null || bindings.isEmpty()) {
            return json;
        }
        try {
            JsonNode root = mapper.readTree(json);
            if (root != null && root.isObject()) {
                inject((ObjectNode) root, bindings, 0);
                return mapper.writeValueAsString(root);
            }
        } catch (Exception ignored) {
            return json;
        }
        return json;
    }

    static String fieldDiff(String baseline, String followUp, ObjectMapper mapper) {
        if (baseline == null || followUp == null) {
            return null;
        }
        try {
            JsonNode before = mapper.readTree(baseline);
            JsonNode after = mapper.readTree(followUp);
            if (before == null || after == null || !before.isObject() || !after.isObject()) {
                return baseline.equals(followUp) ? null : "response bodies differed";
            }
            Set<String> changed = new LinkedHashSet<>();
            collectDiff("", before, after, changed, 0);
            if (changed.isEmpty()) {
                return null;
            }
            return "User A's follow-up JSON fields changed: " + String.join(", ", changed);
        } catch (Exception ignored) {
            return baseline.equals(followUp) ? null : "response bodies differed";
        }
    }

    private static void inject(ObjectNode node, Map<String, String> bindings, int depth) {
        if (depth > MAX_DEPTH) {
            return;
        }
        Iterator<String> names = node.fieldNames();
        Set<String> fields = new LinkedHashSet<>();
        names.forEachRemaining(fields::add);
        for (String field : fields) {
            JsonNode value = node.get(field);
            String binding = bindingFor(field, bindings);
            if (binding != null && (value == null || value.isNull() || value.isTextual() || value.isNumber())) {
                node.put(field, binding);
            } else if (value != null && value.isObject()) {
                inject((ObjectNode) value, bindings, depth + 1);
            }
        }
        for (Map.Entry<String, String> binding : bindings.entrySet()) {
            if (!node.has(binding.getKey()) && looksLikeId(binding.getKey())) {
                node.put(binding.getKey(), binding.getValue());
            }
        }
    }

    private static String bindingFor(String field, Map<String, String> bindings) {
        if (bindings.containsKey(field)) {
            return bindings.get(field);
        }
        if (looksLikeId(field)) {
            if (bindings.containsKey("id")) {
                return bindings.get("id");
            }
            if (bindings.size() == 1) {
                return bindings.values().iterator().next();
            }
        }
        return null;
    }

    private static boolean looksLikeId(String name) {
        return "id".equals(name) || name.endsWith("Id") || name.endsWith("_id");
    }

    private static void collectDiff(String prefix, JsonNode before, JsonNode after, Set<String> changed, int depth) {
        if (depth > MAX_DEPTH) {
            return;
        }
        Set<String> names = new LinkedHashSet<>();
        before.fieldNames().forEachRemaining(names::add);
        after.fieldNames().forEachRemaining(names::add);
        for (String name : names) {
            if (IGNORED_DIFF_FIELDS.contains(name)) {
                continue;
            }
            String path = prefix.isEmpty() ? name : prefix + "." + name;
            JsonNode left = before.get(name);
            JsonNode right = after.get(name);
            if (left == null || right == null) {
                changed.add(path);
                continue;
            }
            if (left.isObject() && right.isObject()) {
                collectDiff(path, left, right, changed, depth + 1);
            } else if (!left.equals(right)) {
                changed.add(path);
            }
        }
    }
}
