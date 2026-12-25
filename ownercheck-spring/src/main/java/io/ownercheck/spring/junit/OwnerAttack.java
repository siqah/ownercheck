package io.ownercheck.spring.junit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a no-argument helper method that supplies the request body for a {@code PUT},
 * {@code PATCH}, or {@code DELETE} attack when automatic payload synthesis cannot build
 * one, or when a specific payload is desired.
 *
 * <p>The returned value is serialized as JSON and sent as User B. Include a string
 * containing {@code CANARY} (case-insensitive) or starting with {@code OC-} so User A's
 * follow-up read can prove that the mutation changed User A's data. Explicit
 * {@code .attackBody(...)} configuration wins over an annotated helper for the same
 * method and endpoint.</p>
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface OwnerAttack {

    /** Path template of the attacked endpoint, for example {@code /api/orders/{id}}. */
    String endpoint();

    /** HTTP method of the attacked endpoint: {@code PUT}, {@code PATCH}, or {@code DELETE}. */
    String method();
}
