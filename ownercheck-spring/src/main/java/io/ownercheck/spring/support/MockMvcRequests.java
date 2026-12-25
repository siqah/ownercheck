package io.ownercheck.spring.support;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.request.AbstractMockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Mutates MockMvc requests through {@link AbstractMockHttpServletRequestBuilder}.
 *
 * <p>Spring Framework 6 redeclares builder methods on {@link MockHttpServletRequestBuilder}
 * with that concrete return type. Spring Framework 7 keeps them only on the abstract
 * builder. Calling the abstract methods keeps one ownercheck jar usable on both.</p>
 */
public final class MockMvcRequests {

    private MockMvcRequests() {
    }

    public static void acceptJson(MockHttpServletRequestBuilder request) {
        builder(request).header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);
    }

    public static void jsonBody(MockHttpServletRequestBuilder request, MediaType contentType, String jsonBody) {
        builder(request).contentType(contentType);
        builder(request).content(jsonBody);
    }

    public static void param(MockHttpServletRequestBuilder request, String name, String value) {
        builder(request).param(name, value);
    }

    public static void queryParam(MockHttpServletRequestBuilder request, String name, String value) {
        builder(request).queryParam(name, value);
    }

    public static void with(MockHttpServletRequestBuilder request, RequestPostProcessor processor) {
        builder(request).with(processor);
    }

    @SuppressWarnings("rawtypes")
    private static AbstractMockHttpServletRequestBuilder builder(MockHttpServletRequestBuilder request) {
        return request;
    }
}
