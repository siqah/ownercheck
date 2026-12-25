package io.ownercheck.junit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares that an endpoint is intentionally readable or writable by any caller, so
 * ownercheck reports it as {@code PUBLIC_ALLOWED} instead of attacking it.
 *
 * <p>Application code can depend on {@code ownercheck-annotations} at compile scope
 * while {@code ownercheck-spring} stays a test dependency. The configuration
 * alternative is {@code OwnerCheck...allowPublic("GET", "/api/products/{id}")}.</p>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
public @interface PublicEndpoint {

    /** Optional explanation included in the report evidence. */
    String reason() default "";
}
