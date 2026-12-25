package io.ownercheck.spring.junit;

import io.ownercheck.core.model.AuditReport;
import io.ownercheck.spring.OwnerCheck;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.ParameterContext;
import org.junit.jupiter.api.extension.ParameterResolutionException;
import org.junit.jupiter.api.extension.ParameterResolver;

import java.lang.reflect.Parameter;

/**
 * JUnit 5 extension behind {@link OwnerCheckTest}.
 *
 * <p>Before the first test method of a class, it asks the test instance (which must
 * implement {@link OwnerCheckConfigurer}) for its builder, registers any
 * {@code @OwnerSeed} and {@code @OwnerAttack} helpers on the test instance, runs the
 * audit once, and stores the report for the class. Test methods can inject that
 * {@link AuditReport} as a parameter.</p>
 */
public final class OwnerCheckExtension implements BeforeEachCallback, ParameterResolver {

    private static final ExtensionContext.Namespace NAMESPACE =
            ExtensionContext.Namespace.create(OwnerCheckExtension.class);

    @Override
    public void beforeEach(ExtensionContext context) {
        ExtensionContext classContext = classContext(context);
        Object testInstance = context.getRequiredTestInstance();
        if (!(testInstance instanceof OwnerCheckConfigurer configurer)) {
            throw new IllegalStateException(
                    "@OwnerCheckTest requires " + testInstance.getClass().getName()
                            + " to implement " + OwnerCheckConfigurer.class.getName());
        }
        classContext.getStore(NAMESPACE).getOrComputeIfAbsent(AuditReport.class, key -> {
            OwnerCheck.Builder builder = configurer.configureOwnerCheck();
            if (builder == null) {
                throw new IllegalStateException("configureOwnerCheck() returned null");
            }
            if (!builder.reportDirectoryExplicit()) {
                builder.reportTo(java.nio.file.Path.of(
                        "target", "ownercheck", testInstance.getClass().getSimpleName()));
            }
            return builder.seedFrom(testInstance).attackBodyFrom(testInstance).run();
        });
    }

    @Override
    public boolean supportsParameter(ParameterContext parameterContext, ExtensionContext extensionContext) {
        Parameter parameter = parameterContext.getParameter();
        return parameter.getType() == AuditReport.class;
    }

    @Override
    public Object resolveParameter(ParameterContext parameterContext, ExtensionContext extensionContext) {
        AuditReport report = classContext(extensionContext).getStore(NAMESPACE)
                .get(AuditReport.class, AuditReport.class);
        if (report == null) {
            throw new ParameterResolutionException(
                    "No AuditReport is available; was the audit method executed before parameter resolution?");
        }
        return report;
    }

    private static ExtensionContext classContext(ExtensionContext context) {
        return context.getParent().orElse(context);
    }
}
