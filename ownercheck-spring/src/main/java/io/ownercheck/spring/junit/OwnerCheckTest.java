package io.ownercheck.spring.junit;

import org.junit.jupiter.api.extension.ExtendWith;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Runs an ownercheck audit once before the test methods of a Spring test class.
 *
 * <p>The test class must implement {@link OwnerCheckConfigurer}. The extension obtains
 * the configured builder after Spring has injected the test instance, runs the audit,
 * and exposes the resulting {@link io.ownercheck.core.model.AuditReport} as a test
 * method parameter.</p>
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@ExtendWith(OwnerCheckExtension.class)
public @interface OwnerCheckTest {
}
