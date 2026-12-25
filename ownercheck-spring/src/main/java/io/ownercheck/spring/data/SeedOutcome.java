package io.ownercheck.spring.data;

import io.ownercheck.core.model.SeededResource;

import java.util.Objects;
import java.util.Optional;

/**
 * Result of trying to seed one target endpoint.
 *
 * @param resource      the seed when successful; {@code null} otherwise
 * @param tier          which tier succeeded, for diagnostics
 * @param failureReason why no seed was produced; empty on success
 */
public record SeedOutcome(SeededResource resource, String tier, String failureReason) {

    public SeedOutcome {
        failureReason = failureReason == null ? "" : failureReason;
        tier = tier == null ? "" : tier;
        if (resource == null && failureReason.isBlank()) {
            throw new IllegalArgumentException("A failed seed outcome must have a reason");
        }
        if (resource != null && tier.isBlank()) {
            throw new IllegalArgumentException("A successful seed outcome must name its tier");
        }
    }

    public static SeedOutcome seeded(SeededResource resource, String tier) {
        Objects.requireNonNull(resource, "resource");
        return new SeedOutcome(resource, tier, "");
    }

    public static SeedOutcome failed(String reason) {
        return new SeedOutcome(null, "", reason);
    }

    public boolean isSeeded() {
        return resource != null;
    }

    public Optional<SeededResource> resourceOptional() {
        return Optional.ofNullable(resource);
    }
}
