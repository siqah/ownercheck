package io.ownercheck.spring.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonPathsTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void readsRootNestedAndIndexedScalars() throws Exception {
        JsonNode root = objectMapper.readTree("""
                {
                  "id": 42,
                  "uuid": "u-1",
                  "data": {
                    "id": 7,
                    "item": {
                      "id": 9,
                      "name": "  trimmed  ",
                      "empty": "   ",
                      "meta": {"x": 1},
                      "tags": ["a", "b"],
                      "active": true
                    }
                  },
                  "items": [{"id": 100}, {"id": 101}]
                }
                """);

        assertEquals("42", JsonPaths.read(root, "id"));
        assertEquals("u-1", JsonPaths.read(root, "uuid"));
        assertEquals("9", JsonPaths.read(root, "data.item.id"));
        assertEquals("7", JsonPaths.read(root, "data.id"));
        assertEquals("trimmed", JsonPaths.read(root, "data.item.name"));
        assertEquals("101", JsonPaths.read(root, "items[1].id"));
        assertEquals("a", JsonPaths.read(root, "data.item.tags[0]"));
        assertEquals("9", JsonPaths.read(root, "$.data.item.id"));
        assertEquals("9", JsonPaths.read(root, "$data.item.id"));
        assertEquals("42", JsonPaths.read(root, "$..id"));
        assertEquals("true", JsonPaths.read(root, "data.item.active"));
    }

    @Test
    void returnsNullForMissingOrNonScalarValues() throws Exception {
        JsonNode root = objectMapper.readTree("""
                {
                  "data": {
                    "item": {
                      "id": 9,
                      "empty": "   ",
                      "nullable": null,
                      "meta": {"x": 1},
                      "tags": ["a", "b"]
                    }
                  },
                  "items": [{"id": 100}]
                }
                """);

        assertNull(JsonPaths.read(root, "missing"));
        assertNull(JsonPaths.read(root, "data.missing.id"));
        assertNull(JsonPaths.read(root, "data.item.meta"));
        assertNull(JsonPaths.read(root, "data.item.tags"));
        assertNull(JsonPaths.read(root, "data.item.empty"));
        assertNull(JsonPaths.read(root, "data.item.nullable"));
        assertNull(JsonPaths.read(root, "data.item.id[0]"));
        assertNull(JsonPaths.read(root, "data.item.name[0]"));
        assertNull(JsonPaths.read(root, "items[5].id"));
        assertNull(JsonPaths.read(root, "data.id"));
        assertNull(JsonPaths.read(root, "data.item.meta.x.y"));
    }

    @Test
    void acceptsValidPaths() {
        for (String path : new String[] {
                "id", "data.item.id", "items[0].id", "[0].id", "$.data.id", "$data.id",
                "items[0][1].id", "data.items[10].name", "$..id", "data..id"}) {
            assertDoesNotThrow(() -> JsonPaths.validate(path), path);
        }
    }

    @Test
    void rejectsMalformedPaths() {
        for (String path : new String[] {
                "", "   ", "$", "$.", ".id", "id.", "data.[0]", "items[]",
                "items[x]", "items[-1]", "items[0", "items[0]id", "data]", "a.[0]"}) {
            IllegalArgumentException error =
                    assertThrows(IllegalArgumentException.class, () -> JsonPaths.validate(path), path);
            assertTrue(error.getMessage().contains("Invalid JSON path"), error.getMessage());
        }
        assertThrows(NullPointerException.class, () -> JsonPaths.validate(null));
    }

    @Test
    void readRequiresRootAndPath() throws Exception {
        JsonNode root = objectMapper.readTree("{\"id\":1}");

        assertThrows(NullPointerException.class, () -> JsonPaths.read(null, "id"));
        assertThrows(NullPointerException.class, () -> JsonPaths.read(root, null));
    }
}
