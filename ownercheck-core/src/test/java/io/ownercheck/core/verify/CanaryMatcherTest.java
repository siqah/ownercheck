package io.ownercheck.core.verify;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class CanaryMatcherTest {

    @Test
    void findsRawEscapedAndEncodedCanaries() {
        Set<String> canaries = Set.of("OC-CANARY-abc");
        assertEquals("OC-CANARY-abc", CanaryMatcher.firstMatch(canaries, "{\"n\":\"OC-CANARY-abc\"}"));
        assertEquals("OC-CANARY-abc", CanaryMatcher.firstMatch(canaries, "OC-CANARY-\\u0061bc"));
        assertEquals("OC-CANARY-abc", CanaryMatcher.firstMatch(canaries, "OC-CANARY%2Dabc"));
        assertNull(CanaryMatcher.firstMatch(canaries, "{\"n\":\"other\"}"));
    }
}
