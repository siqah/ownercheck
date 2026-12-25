package io.ownercheck.spring.identity;

import io.ownercheck.spring.support.MockMvcRequests;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Spring Security MockMvc identity helpers. Requires {@code spring-security-test}
 * on the test classpath.
 */
public final class SecurityIdentities {

    private SecurityIdentities() {
    }

    /** Authenticates as a Spring Security user with the given username and roles. */
    public static IdentityProvider user(String username, String... roles) {
        return request -> MockMvcRequests.with(request, postProcessor("user", username, roles));
    }

    /** Authenticates with a bearer JWT produced by Spring Security's {@code jwt()} helper. */
    public static IdentityProvider jwt() {
        return request -> MockMvcRequests.with(request, postProcessor("jwt", null, new String[0]));
    }

    private static RequestPostProcessor postProcessor(String factory, String username, String[] roles) {
        try {
            Class<?> processors = Class.forName(
                    "org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors");
            if ("jwt".equals(factory)) {
                Object builder = processors.getMethod("jwt").invoke(null);
                return (RequestPostProcessor) builder;
            }
            Object builder = processors.getMethod("user", String.class).invoke(null, username);
            if (roles != null && roles.length > 0) {
                builder = builder.getClass().getMethod("roles", String[].class).invoke(builder, (Object) roles);
            }
            return (RequestPostProcessor) builder;
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException(
                    "spring-security-test is required for SecurityIdentities helpers", e);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Could not create Spring Security identity: " + e.getMessage(), e);
        }
    }
}
