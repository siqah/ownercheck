package io.ownercheck.spring.identity;

import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Applies the identity of User A or User B to a MockMvc request.
 *
 * <p>JWT headers, session cookies, and Spring Security post-processors all work, for
 * example {@code request -> request.header("Authorization", "Bearer " + token)} or
 * {@code request -> request.with(SecurityMockMvcRequestPostProcessors.user("alice"))}.</p>
 */
@FunctionalInterface
public interface IdentityProvider {

    void apply(MockHttpServletRequestBuilder request);
}
