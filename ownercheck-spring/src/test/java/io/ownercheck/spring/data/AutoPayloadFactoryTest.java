package io.ownercheck.spring.data;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.ownercheck.spring.data.AutoPayloadFactory.GeneratedPayload;
import io.ownercheck.spring.data.AutoPayloadFactory.PayloadGenerationException;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AutoPayloadFactoryTest {

    private static final String CANARY = "OC-CANARY-test123";

    private final AutoPayloadFactory factory = new AutoPayloadFactory();

    @Test
    void injectsCanaryIntoNormalStringAndLeavesServerControlledFieldsEmpty() {
        GeneratedPayload generated = factory.generate(CreateOrder.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals(CANARY, payload.get("name"));
        assertEquals(Set.of(CANARY), generated.canaryValues());

        assertNull(payload.get("id"));
        assertNull(payload.get("ownerId"));
        assertNull(payload.get("status"));
        assertEquals(1L, payload.get("quantity"));
        assertEquals(1, payload.get("priority"));
        assertTrue((Boolean) payload.get("giftWrap"));

        // Server-controlled booleans default to false, other fields map to null/empty shapes.
        assertEquals(false, payload.get("deleted"));
        assertTrue(((List<?>) payload.get("tags")).isEmpty());
        assertEquals(0, ((String[]) payload.get("labels")).length);
        assertNull(payload.get("metadata"));
        assertNull(payload.get("coupon"));
    }

    @Test
    void usesEmailAndUrlHeuristicsWhenThoseStringsAreTheOnlyCanaryCarriers() {
        GeneratedPayload generated = factory.generate(ContactRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals(CANARY + "@example.test", payload.get("email"));
        assertEquals("https://example.test/" + CANARY, payload.get("websiteUrl"));
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void suppliesSafeDefaultsForLocaleAndPhoneStrings() {
        GeneratedPayload generated = factory.generate(ProfileRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals("USD", payload.get("currency"));
        assertEquals("US", payload.get("country"));
        assertEquals("en", payload.get("locale"));
        assertEquals("+15555550100", payload.get("phone"));
        assertEquals(CANARY, payload.get("displayName"));
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void honoursJsonPropertyAndJsonIgnoreAndSkipsTransientAndStaticFields() {
        GeneratedPayload generated = factory.generate(AnnotatedRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals(Set.of("display_name", "count", "locked"), payload.keySet());
        assertEquals(CANARY, payload.get("display_name"));
        assertEquals(1, payload.get("count"));
        assertEquals(true, payload.get("locked"));
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void supportsNestedDtosAndRecordsWhenTopLevelHasNoUsableStringField() {
        GeneratedPayload generated = factory.generate(Envelope.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        Map<?, ?> address = assertInstanceOf(Map.class, payload.get("address"));
        assertEquals(CANARY, address.get("street"));
        assertEquals(CANARY, address.get("city"));
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void leavesNestedServerControlledFieldsEmpty() {
        GeneratedPayload generated = factory.generate(OrderWithOwner.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        Map<?, ?> owner = assertInstanceOf(Map.class, payload.get("owner"));
        assertNull(owner.get("id"));
        assertNull(owner.get("userId"));
        assertEquals(CANARY, owner.get("name"));
    }

    @Test
    void topLevelStringBodyIsTheCanary() {
        GeneratedPayload generated = factory.generate(String.class, CANARY);

        assertEquals(CANARY, generated.payload());
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void topLevelMapAndObjectBodiesUseNameField() {
        for (Class<?> type : List.of(Map.class, Object.class)) {
            GeneratedPayload generated = factory.generate(type, CANARY);
            Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
            assertEquals(Map.of("name", CANARY), payload);
            assertEquals(Set.of(CANARY), generated.canaryValues());
        }
    }

    @Test
    void failsWhenNoFieldCanCarryTheCanary() {
        PayloadGenerationException error =
                assertThrows(PayloadGenerationException.class, () -> factory.generate(NumericOnly.class, CANARY));
        assertTrue(error.getMessage().contains("no usable string field"), error.getMessage());
    }

    @Test
    void failsClearlyForUnsupportedRootShapes() {
        for (Class<?> type : List.of(List.class, String[].class, Marker.class, LocalDate.class, Integer.class)) {
            PayloadGenerationException error =
                    assertThrows(PayloadGenerationException.class, () -> factory.generate(type, CANARY));
            assertTrue(error.getMessage().contains("Unsupported request body type"), type + ": " + error.getMessage());
        }
    }

    @Test
    void rejectsNullAndBlankCanaries() {
        assertThrows(NullPointerException.class, () -> factory.generate(CreateOrder.class, null));
        assertThrows(NullPointerException.class, () -> factory.generate(null, CANARY));
        assertThrows(IllegalArgumentException.class, () -> factory.generate(CreateOrder.class, "  "));
        assertFalse(factory.generate(CreateOrder.class, CANARY).canaryValues().isEmpty());
    }

    // --- fixtures -----------------------------------------------------------------------

    interface Marker {
    }

    enum Priority {
        LOW, HIGH
    }

    record CreateOrder(
            String id,
            String ownerId,
            String status,
            String name,
            long quantity,
            Integer priority,
            boolean giftWrap,
            Boolean deleted,
            List<String> tags,
            String[] labels,
            Map<String, String> metadata,
            Optional<String> coupon) {
    }

    record ContactRequest(String email, String websiteUrl) {
    }

    record ProfileRequest(
            String currency,
            String country,
            String locale,
            String phone,
            String displayName) {
    }

    record Envelope(Integer count, Address address) {
    }

    record Address(String street, String city) {
    }

    record Owner(String id, String userId, String name) {
    }

    record OrderWithOwner(String note, Owner owner) {
    }

    record NumericOnly(int quantity, Integer priority, boolean active, Priority level) {
    }

    static class AnnotatedRequest {
        @JsonProperty("display_name")
        private String name;

        @JsonIgnore
        private String internalNote = "CANARY-should-not-appear";

        private transient String cached = "CANARY-transient";

        private static String shared = "CANARY-static";

        private int count = 2;

        private boolean locked;
    }
}
