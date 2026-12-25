package io.ownercheck.spring.junit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a no-argument helper method that supplies User A's seed data.
 *
 * <p>When the method returns a payload object, the annotation's {@code endpoint} and
 * {@code method} identify the collection POST endpoint that creates the resource. The
 * payload is serialized as JSON and sent as User A; include a string containing
 * {@code CANARY} (or starting with {@code OC-}) so the returned data can be proven
 * leaked. When the method returns a {@link io.ownercheck.core.model.SeededResource},
 * that value is used directly and its own endpoint identifies the target.</p>
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface OwnerSeed {

    /** Path template of the creating endpoint, for example {@code /api/orders}. */
    String endpoint();

    /** HTTP method of the creating endpoint. */
    String method() default "POST";

    /**
     * Query parameters to send with the creating POST, each written as {@code name=value}.
     * Values may contain {@code =} after the first separator. Explicit {@code .seedQuery(...)}
     * configuration wins over these entries for the same creating endpoint.
     */
    String[] query() default {};
}
