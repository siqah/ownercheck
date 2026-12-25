package io.ownercheck.spring.data;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Replaces {@code {bindingName}} tokens inside string values of a Tier 1 seed payload
 * with generated parent/creator bindings. Only known tokens are changed; collection walks
 * are depth-limited so deeply nested payloads cannot exhaust the stack.
 */
final class SeedPayloadBindings {

    static final int MAX_DEPTH = 32;
    private static final Pattern TOKEN = Pattern.compile("\\{([^{}]+)}");

    private SeedPayloadBindings() {
    }

    static JsonNode substitute(JsonNode root, Map<String, String> bindings) {
        if (root == null || bindings == null || bindings.isEmpty()) {
            return root;
        }
        return substituteNode(root, bindings, 0);
    }

    static String substituteText(String text, Map<String, String> bindings) {
        if (text == null || text.indexOf('{') < 0 || bindings == null || bindings.isEmpty()) {
            return text;
        }
        Matcher matcher = TOKEN.matcher(text);
        StringBuilder result = new StringBuilder();
        boolean changed = false;
        while (matcher.find()) {
            String replacement = bindings.get(matcher.group(1));
            if (replacement == null) {
                matcher.appendReplacement(result, Matcher.quoteReplacement(matcher.group()));
            } else {
                matcher.appendReplacement(result, Matcher.quoteReplacement(replacement));
                changed = true;
            }
        }
        matcher.appendTail(result);
        return changed ? result.toString() : text;
    }

    private static JsonNode substituteNode(JsonNode node, Map<String, String> bindings, int depth) {
        if (node == null || depth > MAX_DEPTH) {
            return node;
        }
        if (node.isTextual()) {
            return TextNode.valueOf(substituteText(node.asText(), bindings));
        }
        if (node.isObject()) {
            ObjectNode object = (ObjectNode) node;
            List<String> fieldNames = new ArrayList<>();
            object.fieldNames().forEachRemaining(fieldNames::add);
            for (String fieldName : fieldNames) {
                object.set(fieldName, substituteNode(object.get(fieldName), bindings, depth + 1));
            }
            return object;
        }
        if (node.isArray()) {
            ArrayNode array = (ArrayNode) node;
            for (int i = 0; i < array.size(); i++) {
                array.set(i, substituteNode(array.get(i), bindings, depth + 1));
            }
            return array;
        }
        return node;
    }
}
