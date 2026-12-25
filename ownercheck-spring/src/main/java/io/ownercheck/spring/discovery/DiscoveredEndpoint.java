package io.ownercheck.spring.discovery;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import org.springframework.web.method.HandlerMethod;

import java.util.List;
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

    /** Returns declared query parameter metadata, including requiredness and type. */
    public List<QueryParameter> queryParameters() {
        return SpringEndpointDiscovery.queryParameters(handlerMethod);
    }

    /** True for the methods ownercheck attacks, including POST routes with a resource id. */
    public boolean isAttackTarget() {
        HttpMethod method = spec.httpMethod();
        if (method == HttpMethod.GET
                || method == HttpMethod.PUT
                || method == HttpMethod.PATCH
                || method == HttpMethod.DELETE) {
            return true;
        }
        return method == HttpMethod.POST && !spec.pathVariables().isEmpty();
    }

    /** True for collection GET lists such as {@code GET /api/orders}. */
    public boolean isCollectionList() {
        return spec.httpMethod() == HttpMethod.GET
                && spec.pathVariables().isEmpty()
                && spec.queryParams().isEmpty();
    }

    public String key() {
        return SpringEndpointDiscovery.endpointKey(spec);
    }
}
