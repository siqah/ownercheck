package io.ownercheck.spring.support;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Reads simple JSON paths such as {@code id}, {@code data.item.id}, or
 * {@code data.items[0].id}. Paths are dotted object fields with optional array
 * indexes; wildcards, filters, and expressions are not supported.
 */
public final class JsonPaths {

    private JsonPaths() {
    }

    /** Validates the path syntax, throwing {@link IllegalArgumentException} when malformed. */
    public static void validate(String path) {
        parse(path);
    }

    /**
     * Reads a scalar value at {@code path}, trimmed. Returns {@code null} when the path
     * is missing, points at an object/array/null, or resolves to blank text.
     */
    public static String read(JsonNode root, String path) {
        Objects.requireNonNull(root, "root");
        JsonNode node = root;
        List<Step> steps = parse(path);
        for (int s = 0; s < steps.size(); s++) {
            Step step = steps.get(s);
            if (node == null || node.isMissingNode() || node.isNull()) {
                return null;
            }
            if (step.recursive()) {
                if (s + 1 >= steps.size() || steps.get(s + 1).property() == null) {
                    return null;
                }
                node = findDescendant(node, steps.get(s + 1).property(), 0);
                s++;
                continue;
            }
            if (step.property() != null) {
                if (!node.isObject()) {
                    return null;
                }
                node = node.get(step.property());
            } else {
                if (!node.isArray() || step.index() >= node.size()) {
                    return null;
                }
                node = node.get(step.index());
            }
        }
        if (node == null || !node.isValueNode() || node.isNull() || node.isMissingNode()) {
            return null;
        }
        String value = node.asText().trim();
        return value.isEmpty() ? null : value;
    }

    private static List<Step> parse(String path) {
        Objects.requireNonNull(path, "jsonPath");
        String raw = path.trim();
        if (raw.isEmpty()) {
            throw invalid(path, "must not be blank");
        }
        if (raw.startsWith("$")) {
            raw = raw.substring(1);
            if (raw.startsWith(".") && !raw.startsWith("..")) {
                raw = raw.substring(1);
            }
        }
        if (raw.isEmpty() || (raw.startsWith(".") && !raw.startsWith("..")) || raw.endsWith(".")) {
            throw invalid(path, "must start and end with a field name or array index");
        }
        List<Step> steps = new ArrayList<>();
        int i = 0;
        while (i < raw.length()) {
            char c = raw.charAt(i);
            if (c == '.') {
                if (i + 1 < raw.length() && raw.charAt(i + 1) == '.') {
                    steps.add(Step.descend());
                    i += 2;
                    continue;
                }
                char next = raw.charAt(i + 1);
                if (next == '[' || next == ']') {
                    throw invalid(path, "contains an empty field segment");
                }
                i++;
                continue;
            }
            if (c == '[') {
                int close = raw.indexOf(']', i + 1);
                if (close < 0) {
                    throw invalid(path, "has an unclosed array index");
                }
                String inside = raw.substring(i + 1, close);
                if (inside.isEmpty() || !inside.chars().allMatch(Character::isDigit)) {
                    throw invalid(path, "array indexes must be non-negative integers");
                }
                try {
                    steps.add(Step.index(Integer.parseInt(inside)));
                } catch (NumberFormatException e) {
                    throw invalid(path, "array index is too large");
                }
                i = close + 1;
                if (i < raw.length() && raw.charAt(i) != '.' && raw.charAt(i) != '[') {
                    throw invalid(path, "array indexes must be followed by '.' or another index");
                }
                continue;
            }
            if (c == ']') {
                throw invalid(path, "has an unmatched ']'");
            }
            int end = i;
            while (end < raw.length()) {
                char next = raw.charAt(end);
                if (next == '.' || next == '[' || next == ']') {
                    break;
                }
                end++;
            }
            if (end == i) {
                throw invalid(path, "contains an empty field segment");
            }
            steps.add(Step.property(raw.substring(i, end)));
            i = end;
            if (i < raw.length() && raw.charAt(i) == ']') {
                throw invalid(path, "has an unmatched ']'");
            }
        }
        return steps;
    }

    private static JsonNode findDescendant(JsonNode node, String property, int depth) {
        if (node == null || depth > 32) {
            return null;
        }
        if (node.isObject() && node.has(property)) {
            return node.get(property);
        }
        if (node.isContainerNode()) {
            for (JsonNode child : node) {
                JsonNode found = findDescendant(child, property, depth + 1);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private static IllegalArgumentException invalid(String path, String reason) {
        return new IllegalArgumentException("Invalid JSON path '" + path + "': " + reason);
    }

    private record Step(String property, int index, boolean recursive) {
        static Step property(String name) {
            return new Step(name, -1, false);
        }

        static Step index(int value) {
            return new Step(null, value, false);
        }

        static Step descend() {
            return new Step(null, -1, true);
        }
    }
}
