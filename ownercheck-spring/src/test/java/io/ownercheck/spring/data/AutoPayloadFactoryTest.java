package io.ownercheck.spring.data;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.PropertyNamingStrategy;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import io.ownercheck.spring.data.AutoPayloadFactory.GeneratedPayload;
import io.ownercheck.spring.data.AutoPayloadFactory.PayloadGenerationException;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Negative;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import org.junit.jupiter.api.Test;

import java.beans.ConstructorProperties;
import java.time.LocalDate;
import java.util.Collection;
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
    void optionalIntegerIdsAreLeftNullInsteadOfGuessingOne() {
        GeneratedPayload generated = factory.generate(IntegerIdRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertNull(payload.get("id"));
        assertEquals(1, payload.get("petId"));
        assertEquals(CANARY, payload.get("description"));
    }

    @Test
    void shortTelephoneFieldsUseDigitsThatFitMaxSize() {
        GeneratedPayload generated = factory.generate(TelephoneRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals("5555550100", payload.get("telephone"));
        assertEquals(CANARY, payload.get("label"));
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

    @Test
    void satisfiesBeanValidationConstraintsAndRequiredDiscriminators() {
        GeneratedPayload generated = factory.generate(ValidatedRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals(CANARY, payload.get("title"));
        assertEquals(CANARY, payload.get("type"));
        assertEquals(CANARY, payload.get("status"));
        assertEquals(true, payload.get("active"));
        assertEquals(List.of(), payload.get("tags"));
        assertEquals(Map.of(), payload.get("metadata"));
        assertEquals(5, payload.get("retries"));
        assertEquals(1, payload.get("limit"));
        assertEquals(0, payload.get("offset"));
        assertEquals(-1, payload.get("delta"));
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void sizeAndEmailConstraintsShortenOrPadTheCanaryAndRegisterWhatWasSent() {
        GeneratedPayload generated = factory.generate(SizedRequest.class, "OC-CANARY-test123");

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals("RY-test123", payload.get("code"));
        assertEquals("OC-CANARY-test123xxx", payload.get("description"));
        assertEquals("ctest123@example.test", payload.get("contact"));
        assertEquals(Set.of("RY-test123", "OC-CANARY-test123xxx", "ctest123"), generated.canaryValues());
    }

    @Test
    void collectionAndArrayConstraintsGenerateTheMinimumNumberOfItems() {
        GeneratedPayload generated = factory.generate(CollectionRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals(List.of(CANARY), payload.get("labels"));
        Object[] codes = assertInstanceOf(String[].class, payload.get("codes"));
        assertEquals(List.of(CANARY, CANARY), List.of(codes));
        Collection<?> numbers = assertInstanceOf(Collection.class, payload.get("numbers"));
        assertEquals(2, numbers.size());
        assertEquals(List.of(1, 1), List.copyOf(numbers));
        assertEquals(List.of(), payload.get("optionalTags"));
        assertEquals(Set.of(CANARY), generated.canaryValues());
    }

    @Test
    void honoursClassLevelJsonNamingAndGetterJsonProperty() {
        GeneratedPayload snake = factory.generate(NamedRequest.class, CANARY);
        Map<?, ?> snakePayload = assertInstanceOf(Map.class, snake.payload());
        assertEquals(Set.of("display_name", "item_count"), snakePayload.keySet());
        assertEquals(CANARY, snakePayload.get("display_name"));
        assertEquals(1, snakePayload.get("item_count"));

        GeneratedPayload getter = factory.generate(GetterShape.class, CANARY);
        Map<?, ?> getterPayload = assertInstanceOf(Map.class, getter.payload());
        assertEquals(Set.of("public_name"), getterPayload.keySet());
        assertEquals(CANARY, getterPayload.get("public_name"));

        GeneratedPayload getterOnly = factory.generate(GetterOnlyRequest.class, CANARY);
        Map<?, ?> getterOnlyPayload = assertInstanceOf(Map.class, getterOnly.payload());
        assertEquals(Set.of("label", "explicitTitle"), getterOnlyPayload.keySet());
        assertEquals(CANARY, getterOnlyPayload.get("label"));
        assertEquals(CANARY, getterOnlyPayload.get("explicitTitle"));
    }

    @Test
    void supportsStandardJacksonNamingStrategies() {
        assertEquals("display_name", firstKey(SnakeNamed.class, CANARY, false));
        assertEquals("display-name", firstKey(KebabNamed.class, CANARY, false));
        assertEquals("other-field", firstKey(KebabNamed.class, CANARY, true));
        assertEquals("DISPLAY_NAME", firstKey(UpperSnakeNamed.class, CANARY, false));
        assertEquals("display.name", firstKey(LowerDotNamed.class, CANARY, false));
        assertEquals("displayname", firstKey(LowerNamed.class, CANARY, false));
        assertEquals("DisplayName", firstKey(UpperCamelNamed.class, CANARY, false));
        assertEquals("OtherField", firstKey(UpperCamelNamed.class, CANARY, true));
    }

    @Test
    void usesConstructorParametersWhenFieldsAndGettersDoNotDescribeTheShape() {
        GeneratedPayload creator = factory.generate(CreatorRequest.class, "OC-CANARY-test123");
        Map<?, ?> creatorPayload = assertInstanceOf(Map.class, creator.payload());
        assertEquals(Set.of("display_name", "quantity"), creatorPayload.keySet());
        assertEquals("RY-test123", creatorPayload.get("display_name"));
        assertEquals(3, creatorPayload.get("quantity"));
        assertEquals(Set.of("RY-test123"), creator.canaryValues());

        GeneratedPayload publicCtor = factory.generate(PublicConstructorRequest.class, CANARY);
        Map<?, ?> publicPayload = assertInstanceOf(Map.class, publicCtor.payload());
        assertEquals(Set.of("title", "count"), publicPayload.keySet());
        assertEquals(CANARY, publicPayload.get("title"));
        assertEquals(1, publicPayload.get("count"));

        GeneratedPayload annotated = factory.generate(ConstructorPropertiesRequest.class, CANARY);
        Map<?, ?> annotatedPayload = assertInstanceOf(Map.class, annotated.payload());
        assertEquals(Set.of("display_name"), annotatedPayload.keySet());
        assertEquals(CANARY, annotatedPayload.get("display_name"));
    }

    @Test
    void mergesJsonCreatorParametersWithExistingFields() {
        GeneratedPayload generated = factory.generate(MixedCreatorRequest.class, CANARY);

        Map<?, ?> payload = assertInstanceOf(Map.class, generated.payload());
        assertEquals(Set.of("name", "note"), payload.keySet());
        assertEquals(CANARY, payload.get("name"));
        assertEquals(CANARY, payload.get("note"));
    }

    @Test
    void failsClearlyForUnsatisfiableValidationAndUnsupportedNamingOrShapes() {
        PayloadGenerationException size = assertThrows(
                PayloadGenerationException.class, () -> factory.generate(UnsatisfiableSize.class, CANARY));
        assertTrue(size.getMessage().contains("Unsatisfiable @Size"), size.getMessage());
        assertTrue(size.getMessage().contains("name"), size.getMessage());

        PayloadGenerationException numeric = assertThrows(
                PayloadGenerationException.class, () -> factory.generate(UnsatisfiableNumeric.class, CANARY));
        assertTrue(numeric.getMessage().contains("Unsatisfiable numeric"), numeric.getMessage());

        PayloadGenerationException email = assertThrows(
                PayloadGenerationException.class, () -> factory.generate(TinyEmail.class, CANARY));
        assertTrue(email.getMessage().contains("cannot fit an @Email"), email.getMessage());

        PayloadGenerationException tiny = assertThrows(
                PayloadGenerationException.class, () -> factory.generate(TinyCode.class, CANARY));
        assertTrue(tiny.getMessage().contains("cannot fit a unique canary"), tiny.getMessage());

        PayloadGenerationException raw = assertThrows(
                PayloadGenerationException.class, () -> factory.generate(RawListRequest.class, CANARY));
        assertTrue(raw.getMessage().contains("collection element type is not available"), raw.getMessage());

        PayloadGenerationException naming = assertThrows(
                PayloadGenerationException.class, () -> factory.generate(CustomNamedRequest.class, CANARY));
        assertTrue(naming.getMessage().contains("Unsupported @JsonNaming strategy"), naming.getMessage());
    }

    private String firstKey(Class<?> type, String canary, boolean secondField) {
        Map<?, ?> payload = assertInstanceOf(Map.class, factory.generate(type, canary).payload());
        List<?> keys = List.copyOf(payload.keySet());
        return String.valueOf(keys.get(secondField ? 1 : 0));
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

    record TelephoneRequest(@Size(min = 10, max = 10) String telephone, String label) {
    }

    record IntegerIdRequest(Integer id, @NotNull Integer petId, String description) {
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

    static class ValidatedRequest {
        @NotBlank
        private String title;

        @NotNull
        private String type;

        @NotNull
        private String status;

        @NotNull
        private Boolean active;

        @NotNull
        private List<String> tags;

        @NotNull
        private Map<String, String> metadata;

        @Min(5)
        @Max(10)
        private int retries;

        @Positive
        private int limit;

        @PositiveOrZero
        @Max(0)
        private int offset;

        @Negative
        private int delta;
    }

    static class SizedRequest {
        @Size(min = 4, max = 10)
        private String code;

        @Size(min = 20)
        private String description;

        @Email
        @Size(max = 21)
        private String contact;
    }

    static class CollectionRequest {
        @NotEmpty
        private List<String> labels;

        @Size(min = 2, max = 3)
        private String[] codes;

        @Size(min = 2)
        private Set<Integer> numbers;

        @Size(max = 5)
        private List<String> optionalTags;
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    static class NamedRequest {
        private String displayName;
        private int itemCount;

        public String getDisplayName() {
            return displayName;
        }

        public void setDisplayName(String displayName) {
            this.displayName = displayName;
        }

        public int getItemCount() {
            return itemCount;
        }

        public void setItemCount(int itemCount) {
            this.itemCount = itemCount;
        }
    }

    static class GetterShape {
        private String hidden;

        @JsonProperty("public_name")
        public String getHidden() {
            return hidden;
        }

        public void setHidden(String hidden) {
            this.hidden = hidden;
        }

        public String getComputed() {
            return "computed";
        }
    }

    static class GetterOnlyRequest {
        public String getLabel() {
            return null;
        }

        public void setLabel(String label) {
        }

        @JsonProperty("explicitTitle")
        public String getTitleWithoutSetter() {
            return null;
        }

        public String getIgnored() {
            return "ignored";
        }
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    static class SnakeNamed {
        private String displayName;
    }

    @JsonNaming(PropertyNamingStrategies.KebabCaseStrategy.class)
    static class KebabNamed {
        private String displayName;
        private String otherField;
    }

    @JsonNaming(PropertyNamingStrategies.UpperSnakeCaseStrategy.class)
    static class UpperSnakeNamed {
        private String displayName;
    }

    @JsonNaming(PropertyNamingStrategies.LowerDotCaseStrategy.class)
    static class LowerDotNamed {
        private String displayName;
    }

    @JsonNaming(PropertyNamingStrategies.LowerCaseStrategy.class)
    static class LowerNamed {
        private String displayName;
    }

    @JsonNaming(PropertyNamingStrategies.UpperCamelCaseStrategy.class)
    static class UpperCamelNamed {
        private String displayName;
        private String otherField;
    }

    static class CreatorRequest {
        @JsonCreator
        CreatorRequest(
                @JsonProperty("display_name") @Size(max = 10) String displayName,
                @Min(3) int quantity) {
        }
    }

    static class PublicConstructorRequest {
        public PublicConstructorRequest(String title, int count) {
        }
    }

    static class ConstructorPropertiesRequest {
        @ConstructorProperties({"display_name"})
        public ConstructorPropertiesRequest(String title) {
        }
    }

    static class MixedCreatorRequest {
        private String name;

        @JsonCreator
        MixedCreatorRequest(@JsonProperty("name") String name, @JsonProperty("note") String note) {
            this.name = name;
        }

        public String getName() {
            return name;
        }
    }

    static class UnsatisfiableSize {
        @Size(min = 5, max = 2)
        private String name;
    }

    static class UnsatisfiableNumeric {
        @Min(10)
        @Max(5)
        private int count;
    }

    static class TinyEmail {
        @Email
        @Size(max = 10)
        private String contact;
    }

    static class TinyCode {
        @Size(max = 5)
        private String code;
    }

    @SuppressWarnings("rawtypes")
    static class RawListRequest {
        @NotEmpty
        private List labels;
    }

    static class CustomNaming extends PropertyNamingStrategy {
    }

    @JsonNaming(CustomNaming.class)
    static class CustomNamedRequest {
        private String name;
    }
}
