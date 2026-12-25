package io.ownercheck.spring.junit;

import io.ownercheck.spring.OwnerCheck;

/**
 * Implemented by a test class annotated with {@link OwnerCheckTest} to supply its
 * ownercheck configuration after dependency injection has completed.
 */
@FunctionalInterface
public interface OwnerCheckConfigurer {

    /** Returns a fully configured builder that has not been run yet. */
    OwnerCheck.Builder configureOwnerCheck();
}
