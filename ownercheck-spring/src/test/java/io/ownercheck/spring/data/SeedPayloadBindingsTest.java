package io.ownercheck.spring.data;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

class SeedPayloadBindingsTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void substitutesTokensRecursivelyInObjectsAndArrays() throws Exception {
        JsonNode root = objectMapper.readTree("""
                {
                  "parentId": "{parentId}",
                  "label": "CANARY-item-{parentId}",
                  "nested": {
                    "children": [
                      {"ref": "{parentId}"},
                      {"keep": "plain"}
                    ],
                    "unknown": "{other}",
                    "literal": "value={parentId}"
                  }
                }
                """);

        JsonNode result = SeedPayloadBindings.substitute(root, Map.of("parentId", "501"));

        assertEquals("501", result.get("parentId").asText());
        assertEquals("CANARY-item-501", result.get("label").asText());
        assertEquals("501", result.at("/nested/children/0/ref").asText());
        assertEquals("plain", result.at("/nested/children/1/keep").asText());
        assertEquals("{other}", result.at("/nested/unknown").asText());
        assertEquals("value=501", result.at("/nested/literal").asText());
    }

    @Test
    void substitutesRootTextAndDoesNotCascadeInsertedTokens() {
        TextNode root = TextNode.valueOf("CANARY-{orderId}");
        assertEquals("CANARY-77", SeedPayloadBindings.substitute(root, Map.of("orderId", "77")).asText());
        assertSame(root, SeedPayloadBindings.substitute(root, Map.of()));

        assertEquals("{b}-2-{missing}",
                SeedPayloadBindings.substituteText("{a}-{b}-{missing}", Map.of("a", "{b}", "b", "2")));
    }

    @Test
    void stopsAtTheDepthCapInsteadOfRecursingWithoutBound() {
        ObjectNode root = objectMapper.createObjectNode();
        ObjectNode current = root;
        for (int i = 0; i < SeedPayloadBindings.MAX_DEPTH + 8; i++) {
            ObjectNode next = objectMapper.createObjectNode();
            current.set("child", next);
            current = next;
        }
        current.put("id", "{id}");

        JsonNode result = SeedPayloadBindings.substitute(root, Map.of("id", "5"));

        JsonNode deepest = result;
        for (int i = 0; i < SeedPayloadBindings.MAX_DEPTH + 8; i++) {
            deepest = deepest.get("child");
        }
        assertEquals("{id}", deepest.get("id").asText());
    }
}
