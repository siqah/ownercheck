package io.ownercheck.spring.discovery;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import org.springframework.web.method.HandlerMethod;

import java.util.Objects;

/**
 * Internal discovery result: the framework-free endpoint spec plus Spring handler
 * metadata needed for seeding and post-attack state observation.
 *
 * @param publicReason {@code null} unless the handler is annotated with
 *                     {@code @PublicEndpoint}; otherwise the evidence text to report
 */
public record DiscoveredEndpoint(EndpointSpec spec, HandlerMethod handlerMethod, String publicReason) {

    public DiscoveredEndpoint {
        Objects.requireNonNull(spec, "spec");
        Objects.requireNonNull(handlerMethod, "handlerMethod");
    }

    public static DiscoveredEndpoint withoutPublicMarker(EndpointSpec spec, HandlerMethod handlerMethod) {
        return new DiscoveredEndpoint(spec, handlerMethod, null);
    }

    public boolean annotatedPublic() {
        return publicReason != null;
    }

    /** Returns the declared body type, or {@code null} when the handler takes no @RequestBody. */
    public Class<?> requestBodyType() {
        return SpringEndpointDiscovery.requestBodyType(handlerMethod);
    }

    public boolean hasRequestBody() {
        return requestBodyType() != null;
    }

    /** True for the methods ownercheck attacks in v1. */
    public boolean isAttackTarget() {
        HttpMethod method = spec.httpMethod();
        return method == HttpMethod.GET
                || method == HttpMethod.PUT
                || method == HttpMethod.PATCH
                || method == HttpMethod.DELETE;
    }

    public String key() {
        return SpringEndpointDiscovery.endpointKey(spec);
    }
}
