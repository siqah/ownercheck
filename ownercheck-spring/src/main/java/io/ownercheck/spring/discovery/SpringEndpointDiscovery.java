package io.ownercheck.spring.discovery;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.junit.PublicEndpoint;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.MethodParameter;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.ValueConstants;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Reads Spring MVC's {@link RequestMappingHandlerMapping} and converts concrete request
 * mappings into {@link EndpointSpec}s.
 *
 * <p>Every HTTP method is returned by {@link #discoverAll()} because POST mappings are
 * needed as creators. Callers decide which endpoints are audit targets. Patterns with
 * wildcards are skipped because they do not identify one concrete resource.</p>
 */
public final class SpringEndpointDiscovery {

    private static final String PUBLIC_ANNOTATION_EVIDENCE = "@PublicEndpoint";
    private static final ParameterNameDiscoverer PARAMETER_NAMES = new DefaultParameterNameDiscoverer();

    private final RequestMappingHandlerMapping handlerMapping;

    public SpringEndpointDiscovery(RequestMappingHandlerMapping handlerMapping) {
        this.handlerMapping = Objects.requireNonNull(handlerMapping, "handlerMapping");
    }

    /** Returns all concrete endpoints, sorted by path template then HTTP method. */
    public List<EndpointSpec> discover() {
        return discoverAll().stream().map(DiscoveredEndpoint::spec).toList();
    }

    /**
     * Returns endpoints together with their handler metadata. The extra metadata lets the
     * data seeder build a synthetic JSON body and lets the attack executor observe state
     * after mutations.
     */
    public List<DiscoveredEndpoint> discoverAll() {
        Map<String, DiscoveredEndpoint> byKey = new LinkedHashMap<>();

        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : handlerMapping.getHandlerMethods().entrySet()) {
            RequestMappingInfo info = entry.getKey();
            HandlerMethod handlerMethod = entry.getValue();

            // Only application controllers are audited; framework endpoints are noise.
            if (!isApplicationController(handlerMethod)
                    || handlerMethod.getBeanType().getName().endsWith("BasicErrorController")) {
                continue;
            }

            Set<String> patterns = patternsOf(info);
            List<HttpMethod> methods = methodsOf(info);
            if (patterns.isEmpty() || methods.isEmpty()) {
                continue;
            }

            List<String> queryParams = queryParamsOf(handlerMethod);
            String publicReason = publicReasonOf(handlerMethod);
            String requiredContentType = consumedContentTypeOf(info);

            for (String rawPattern : patterns) {
                String pathTemplate = normalizePattern(rawPattern);
                if (pathTemplate == null) {
                    continue;
                }
                for (HttpMethod method : methods) {
                    EndpointSpec spec = new EndpointSpec(
                            method, pathTemplate, List.of(), queryParams, requiredContentType);
                    DiscoveredEndpoint discovered = new DiscoveredEndpoint(spec, handlerMethod, publicReason);
                    byKey.putIfAbsent(key(method, pathTemplate), discovered);
                }
            }
        }

        List<DiscoveredEndpoint> result = new ArrayList<>(byKey.values());
        result.sort(Comparator.comparing((DiscoveredEndpoint endpoint) -> endpoint.spec().pathTemplate())
                .thenComparing(endpoint -> endpoint.spec().httpMethod()));
        return List.copyOf(result);
    }

    private static boolean isApplicationController(HandlerMethod handlerMethod) {
        Class<?> beanType = handlerMethod.getBeanType();
        return AnnotatedElementUtils.hasAnnotation(beanType, RestController.class)
                || AnnotatedElementUtils.hasAnnotation(beanType, Controller.class);
    }

    private static Set<String> patternsOf(RequestMappingInfo info) {
        if (info.getPathPatternsCondition() != null) {
            return info.getPathPatternsCondition().getPatternValues();
        }
        if (info.getPatternsCondition() != null) {
            return info.getPatternsCondition().getPatterns();
        }
        return Set.of();
    }

    private static List<HttpMethod> methodsOf(RequestMappingInfo info) {
        Set<RequestMethod> requestMethods = info.getMethodsCondition().getMethods();
        if (requestMethods.isEmpty()) {
            // An unrestricted @RequestMapping can serve all of these; expand so targets
            // (GET/PUT/PATCH/DELETE) and creators (POST) are represented.
            return List.of(HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE);
        }
        return requestMethods.stream()
                .map(RequestMethod::name)
                .map(name -> {
                    try {
                        return HttpMethod.valueOf(name);
                    } catch (IllegalArgumentException ignored) {
                        return null;
                    }
                })
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();
    }

    private static List<String> queryParamsOf(HandlerMethod handlerMethod) {
        return queryParameters(handlerMethod).stream().map(QueryParameter::name).toList();
    }

    /**
     * Returns named {@code @RequestParam} declarations with requiredness and type
     * metadata. Parameters without an explicit name and without discoverable Java
     * parameter names (for example an unannotated parameter map) are skipped.
     */
    public static List<QueryParameter> queryParameters(HandlerMethod handlerMethod) {
        Objects.requireNonNull(handlerMethod, "handlerMethod");
        Map<String, QueryParameter> parameters = new LinkedHashMap<>();
        for (MethodParameter parameter : handlerParameters(handlerMethod)) {
            RequestParam requestParam = parameter.getParameterAnnotation(RequestParam.class);
            if (requestParam == null) {
                continue;
            }
            String name = firstNonBlank(requestParam.name(), requestParam.value(), parameter.getParameterName());
            if (name == null || parameters.containsKey(name)) {
                continue;
            }
            boolean hasDefault = !ValueConstants.DEFAULT_NONE.equals(requestParam.defaultValue());
            boolean required = requestParam.required()
                    && !hasDefault
                    && parameter.getParameterType() != Optional.class;
            parameters.put(name, new QueryParameter(name, required, parameter.getParameterType()));
        }
        return List.copyOf(parameters.values());
    }

    private static String publicReasonOf(HandlerMethod handlerMethod) {
        String methodReason = publicReasonOf(handlerMethod.getMethod());
        if (methodReason != null) {
            return methodReason;
        }
        return publicReasonOf(handlerMethod.getBeanType());
    }

    private static String publicReasonOf(java.lang.reflect.AnnotatedElement element) {
        PublicEndpoint annotationsModule = AnnotatedElementUtils.findMergedAnnotation(element, PublicEndpoint.class);
        if (annotationsModule != null) {
            return annotationReason(annotationsModule.reason());
        }
        io.ownercheck.spring.junit.PublicEndpoint springModule = AnnotatedElementUtils.findMergedAnnotation(
                element, io.ownercheck.spring.junit.PublicEndpoint.class);
        return springModule == null ? null : annotationReason(springModule.reason());
    }

    private static String annotationReason(String rawReason) {
        String reason = rawReason == null ? "" : rawReason.trim();
        return reason.isEmpty() ? PUBLIC_ANNOTATION_EVIDENCE : PUBLIC_ANNOTATION_EVIDENCE + ": " + reason;
    }

    private static String consumedContentTypeOf(RequestMappingInfo info) {
        return info.getConsumesCondition().getConsumableMediaTypes().stream()
                .findFirst()
                .map(Object::toString)
                .orElse(null);
    }

    private static String normalizePattern(String rawPattern) {
        if (rawPattern == null) {
            return null;
        }
        String pattern = rawPattern.trim();
        if (pattern.isEmpty()) {
            return "/";
        }
        if (!pattern.startsWith("/")) {
            pattern = "/" + pattern;
        }
        if (pattern.length() > 1 && pattern.endsWith("/")) {
            pattern = pattern.substring(0, pattern.length() - 1);
        }
        if (pattern.contains("*") || pattern.contains("?")) {
            return null;
        }
        return pattern;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    static String key(HttpMethod method, String pathTemplate) {
        return method + " " + pathTemplate;
    }

    /** Helper used by tests and the engine to keep endpoint lookup consistent. */
    public static String endpointKey(EndpointSpec spec) {
        return key(spec.httpMethod(), spec.pathTemplate());
    }

    /** Exposes request-body detection on discovered handlers. */
    public static Class<?> requestBodyType(HandlerMethod handlerMethod) {
        for (MethodParameter parameter : handlerParameters(handlerMethod)) {
            if (parameter.hasParameterAnnotation(RequestBody.class)) {
                return parameter.getParameterType();
            }
        }
        return null;
    }

    /**
     * Uses Spring's handler parameters so annotations declared on implemented
     * interfaces (OpenAPI-generated APIs, for example) are visible.
     */
    private static MethodParameter[] handlerParameters(HandlerMethod handlerMethod) {
        MethodParameter[] parameters = handlerMethod.getMethodParameters();
        for (MethodParameter parameter : parameters) {
            parameter.initParameterNameDiscovery(PARAMETER_NAMES);
        }
        return parameters;
    }

    /** Returns the handler mapping used by this discovery instance. */
    public RequestMappingHandlerMapping handlerMapping() {
        return handlerMapping;
    }

    /** Formats the declared mappings for diagnostic messages. */
    public String describeMappings() {
        return handlerMapping.getHandlerMethods().keySet().stream()
                .map(RequestMappingInfo::toString)
                .collect(Collectors.joining(", "));
    }
}
