package io.ownercheck.spring.junit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares that an endpoint is intentionally public.
 *
 * <p>Prefer {@link io.ownercheck.junit.PublicEndpoint} so application code does not
 * need a compile-scope dependency on {@code ownercheck-spring}. This type remains
 * for existing sources.</p>
 *
 * @deprecated Use {@code io.ownercheck.junit.PublicEndpoint}.
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@Deprecated
public @interface PublicEndpoint {

    /** Optional explanation included in the report evidence. */
    String reason() default "";
}
