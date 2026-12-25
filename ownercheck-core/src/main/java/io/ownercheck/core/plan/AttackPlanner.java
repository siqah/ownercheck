package io.ownercheck.core.plan;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;

import java.util.List;

/** Decides which cross-user checks to run and in what order. */
public interface AttackPlanner {

    /**
     * Plans User B attacks against User A's seeded resources.
     *
     * <p>Implementations must return read-only ({@code GET}) checks before any
     * mutating ({@code POST} with a foreign id, {@code PUT}, {@code PATCH},
     * {@code DELETE}) checks.</p>
     */
    List<TestCase> plan(List<EndpointSpec> endpoints, List<SeededResource> seeds);
}
