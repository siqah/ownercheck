package io.ownercheck.spring;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.ownercheck.core.model.AuditReport;
import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;
import io.ownercheck.core.plan.DefaultAttackPlanner;
import io.ownercheck.core.report.DefaultReportWriter;
import io.ownercheck.core.report.ReportWriter;
import io.ownercheck.core.verify.DefaultLeakVerifier;
import io.ownercheck.spring.attack.MockMvcAttackExecutor;
import io.ownercheck.spring.data.SeedOutcome;
import io.ownercheck.spring.data.SeedRegistry;
import io.ownercheck.spring.data.ThreeTierDataSeeder;
import io.ownercheck.spring.discovery.DiscoveredEndpoint;
import io.ownercheck.spring.discovery.SpringEndpointDiscovery;
import io.ownercheck.spring.identity.IdentityProvider;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Entry point for running an ownercheck audit inside a Spring Boot test.
 *
 * <pre>{@code
 * AuditReport report = OwnerCheck.with(mockMvc)
 *     .userA("alice", request -> request.header("Authorization", "Bearer " + tokenA))
 *     .userB("bob", request -> request.header("Authorization", "Bearer " + tokenB))
 *     .includePaths("/api/**")
 *     .excludePaths("/api/health", "/api/auth/**")
 *     .allowPublic("GET", "/api/products/{id}")
 *     .reportTo(Path.of("target/ownercheck"))
 *     .failOnVulnerabilities(true)
 *     .run();
 * }</pre>
 *
 * <p>{@link #with(MockMvc)} resolves the {@link RequestMappingHandlerMapping} from the
 * MockMvc dispatcher's {@link WebApplicationContext}. Use
 * {@link #with(MockMvc, RequestMappingHandlerMapping)} when the mapping is injected
 * explicitly or when several handler mappings exist.</p>
 */
public final class OwnerCheck {

    private static final String DEFAULT_INCLUDE = "/**";
    private static final String DEFAULT_APP_NAME = "ownercheck";
    private static final String DEFAULT_USER_A_ID = "user-a";
    private static final String DEFAULT_USER_B_ID = "user-b";

    private OwnerCheck() {
    }

    /** Creates a builder, discovering the handler mapping from MockMvc's application context. */
    public static Builder with(MockMvc mockMvc) {
        Objects.requireNonNull(mockMvc, "mockMvc");
        WebApplicationContext context = resolveContext(mockMvc);
        if (context == null) {
            throw new IllegalStateException(
                    "MockMvc has no WebApplicationContext, so RequestMappingHandlerMapping cannot be discovered. "
                            + "Use OwnerCheck.with(mockMvc, requestMappingHandlerMapping) instead.");
        }
        return new Builder(mockMvc, resolveMapping(context), context);
    }

    /** Creates a builder with an explicitly supplied handler mapping. */
    public static Builder with(MockMvc mockMvc, RequestMappingHandlerMapping handlerMapping) {
        Objects.requireNonNull(mockMvc, "mockMvc");
        Objects.requireNonNull(handlerMapping, "handlerMapping");
        WebApplicationContext context;
        try {
            context = resolveContext(mockMvc);
        } catch (RuntimeException ignored) {
            context = null;
        }
        return new Builder(mockMvc, handlerMapping, context);
    }

    private static WebApplicationContext resolveContext(MockMvc mockMvc) {
        DispatcherServlet dispatcherServlet = mockMvc.getDispatcherServlet();
        return dispatcherServlet == null ? null : dispatcherServlet.getWebApplicationContext();
    }

    private static RequestMappingHandlerMapping resolveMapping(WebApplicationContext context) {
        Map<String, RequestMappingHandlerMapping> beans = context.getBeansOfType(RequestMappingHandlerMapping.class);
        if (beans.isEmpty()) {
            throw new IllegalStateException("No RequestMappingHandlerMapping bean found in the application context");
        }
        RequestMappingHandlerMapping preferred = beans.get("requestMappingHandlerMapping");
        if (preferred != null) {
            return preferred;
        }
        if (beans.size() == 1) {
            return beans.values().iterator().next();
        }
        throw new IllegalStateException("Multiple RequestMappingHandlerMapping beans found " + beans.keySet()
                + "; use OwnerCheck.with(mockMvc, handlerMapping) to choose one");
    }

    /** Fluent configuration and execution facade. */
    public static final class Builder {

        private final MockMvc mockMvc;
        private final RequestMappingHandlerMapping handlerMapping;
        private final WebApplicationContext context;
        private final AntPathMatcher pathMatcher = new AntPathMatcher();
        private final SeedRegistry seedRegistry = new SeedRegistry();
        private final Set<String> ownerQueryParams = new LinkedHashSet<>();
        private final List<PublicRule> publicRules = new ArrayList<>();

        private IdentityProvider userA;
        private String userAId = DEFAULT_USER_A_ID;
        private IdentityProvider userB;
        private String userBId = DEFAULT_USER_B_ID;
        private List<String> includePatterns = new ArrayList<>(List.of(DEFAULT_INCLUDE));
        private final List<String> excludePatterns = new ArrayList<>();
        private Path reportDirectory = Path.of("target", "ownercheck");
        private boolean failOnVulnerabilities = true;
        private String appName;

        private Builder(MockMvc mockMvc, RequestMappingHandlerMapping handlerMapping, WebApplicationContext context) {
            this.mockMvc = mockMvc;
            this.handlerMapping = handlerMapping;
            this.context = context;
        }

        /** Configures User A's identity; User A owns the seeded records. The display id defaults to {@code user-a}. */
        public Builder userA(IdentityProvider identityProvider) {
            this.userA = Objects.requireNonNull(identityProvider, "userA identity provider");
            this.userAId = DEFAULT_USER_A_ID;
            return this;
        }

        /** Configures User A's identity and the id shown in reports. */
        public Builder userA(String id, IdentityProvider identityProvider) {
            this.userAId = requireText(id, "userA id");
            this.userA = Objects.requireNonNull(identityProvider, "userA identity provider");
            return this;
        }

        /** Configures User B's identity; User B is the attacker. The display id defaults to {@code user-b}. */
        public Builder userB(IdentityProvider identityProvider) {
            this.userB = Objects.requireNonNull(identityProvider, "userB identity provider");
            this.userBId = DEFAULT_USER_B_ID;
            return this;
        }

        /** Configures User B's identity and the id shown in report request summaries. */
        public Builder userB(String id, IdentityProvider identityProvider) {
            this.userBId = requireText(id, "userB id");
            this.userB = Objects.requireNonNull(identityProvider, "userB identity provider");
            return this;
        }

        /** Replaces the included path patterns (Ant-style, matched against path templates). */
        public Builder includePaths(String... patterns) {
            Objects.requireNonNull(patterns, "patterns");
            if (patterns.length == 0) {
                throw new IllegalArgumentException("includePaths requires at least one pattern");
            }
            this.includePatterns = Arrays.stream(patterns).map(OwnerCheck::normalizePattern).collect(Collectors.toList());
            return this;
        }

        /** Adds excluded path patterns (Ant-style, matched against path templates). */
        public Builder excludePaths(String... patterns) {
            Objects.requireNonNull(patterns, "patterns");
            for (String pattern : patterns) {
                this.excludePatterns.add(OwnerCheck.normalizePattern(pattern));
            }
            return this;
        }

        /** Explicitly allowlists an endpoint as public. */
        public Builder allowPublic(HttpMethod method, String pathPattern) {
            Objects.requireNonNull(method, "method");
            String pattern = OwnerCheck.normalizePattern(pathPattern);
            this.publicRules.add(new PublicRule(method, pattern));
            return this;
        }

        /** Explicitly allowlists an endpoint as public, accepting a method name such as {@code "GET"}. */
        public Builder allowPublic(String method, String pathPattern) {
            return allowPublic(parseMethod(method), pathPattern);
        }

        /**
         * Registers an explicit Tier 1 payload recipe for a POST creating endpoint. The
         * payload is serialized as JSON; values containing {@code CANARY} (or starting
         * with {@code OC-}) become the canary set.
         */
        public Builder seed(String method, String pathTemplate, Supplier<?> payloadSupplier) {
            seedRegistry.registerRecipe(parseMethod(method), pathTemplate, payloadSupplier);
            return this;
        }

        /** Registers an explicit Tier 1 recipe with caller-supplied canary values. */
        public Builder seed(String method, String pathTemplate, Supplier<?> payloadSupplier, Set<String> canaryValues) {
            seedRegistry.registerRecipe(parseMethod(method), pathTemplate, payloadSupplier, canaryValues, "explicit seed recipe");
            return this;
        }

        /** Scans the given object (usually the test instance) for {@code @OwnerSeed} methods. */
        public Builder seedFrom(Object source) {
            seedRegistry.registerFrom(source);
            return this;
        }

        /**
         * Declares query parameter names that are owner-scoped. Endpoints without path
         * variables enter scope only when one of their {@code @RequestParam} names is
         * listed here.
         */
        public Builder ownerParam(String... queryParamNames) {
            Objects.requireNonNull(queryParamNames, "queryParamNames");
            for (String name : queryParamNames) {
                this.ownerQueryParams.add(requireText(name, "owner query parameter"));
            }
            return this;
        }

        /** Sets the report directory. Defaults to {@code target/ownercheck}. */
        public Builder reportTo(Path outputDir) {
            this.reportDirectory = Objects.requireNonNull(outputDir, "outputDir");
            return this;
        }

        /** Whether {@link #run()} throws when at least one vulnerability is confirmed. Defaults to {@code true}. */
        public Builder failOnVulnerabilities(boolean fail) {
            this.failOnVulnerabilities = fail;
            return this;
        }

        /** Sets the application name shown in reports. */
        public Builder appName(String appName) {
            this.appName = requireText(appName, "appName");
            return this;
        }

        /**
         * Runs discovery, seeding, attacks, and verification; writes the reports; and
         * returns the aggregate report.
         *
         * @throws OwnerCheckFailureException if vulnerabilities were confirmed and
         *                                    {@code failOnVulnerabilities} is enabled
         */
        public AuditReport run() {
            if (userA == null || userB == null) {
                throw new IllegalStateException("Both userA(...) and userB(...) identities must be configured");
            }

            List<DiscoveredEndpoint> allEndpoints = new SpringEndpointDiscovery(handlerMapping).discoverAll();
            List<DiscoveredEndpoint> inScope = allEndpoints.stream()
                    .filter(this::isInScope)
                    .toList();
            Map<String, DiscoveredEndpoint> endpointsByKey = new LinkedHashMap<>();
            for (DiscoveredEndpoint endpoint : inScope) {
                endpointsByKey.put(endpoint.key(), endpoint);
            }

            Map<String, Finding> findingsByKey = new LinkedHashMap<>();

            // Public endpoints are findings without seeds or attacks.
            for (DiscoveredEndpoint target : inScope) {
                String publicEvidence = publicEvidence(target);
                if (publicEvidence != null) {
                    findingsByKey.put(target.key(), new Finding(
                            FindingStatus.PUBLIC_ALLOWED,
                            target.spec(),
                            summaryWithoutActor(target.spec()),
                            0,
                            publicEvidence));
                }
            }

            ObjectMapper objectMapper = new ObjectMapper();
            ThreeTierDataSeeder seeder = new ThreeTierDataSeeder(
                    mockMvc, objectMapper, seedRegistry, userAId, userA);
            List<SeededResource> seeds = new ArrayList<>();
            List<EndpointSpec> attackableSpecs = new ArrayList<>();
            for (DiscoveredEndpoint target : inScope) {
                if (findingsByKey.containsKey(target.key())) {
                    continue;
                }
                attackableSpecs.add(target.spec());
                SeedOutcome outcome = seeder.seed(target, allEndpoints);
                if (outcome.isSeeded()) {
                    seeds.add(outcome.resource());
                } else {
                    findingsByKey.put(target.key(), new Finding(
                            FindingStatus.UNVERIFIED,
                            target.spec(),
                            summaryWithoutActor(target.spec()),
                            0,
                            outcome.failureReason()));
                }
            }

            List<TestCase> plan = new DefaultAttackPlanner(userBId).plan(attackableSpecs, seeds);
            MockMvcAttackExecutor executor = new MockMvcAttackExecutor(
                    mockMvc, userA, userB, new DefaultLeakVerifier(), allEndpoints, objectMapper);
            for (TestCase testCase : plan) {
                DiscoveredEndpoint target = endpointsByKey.get(SpringEndpointDiscovery.endpointKey(testCase.endpoint()));
                if (target == null) {
                    continue;
                }
                findingsByKey.put(target.key(), executor.execute(testCase, target));
            }

            // A seeded endpoint that the planner could not bind (for example, optional
            // query parameters without values) must be reported honestly, never dropped.
            for (DiscoveredEndpoint target : inScope) {
                findingsByKey.computeIfAbsent(target.key(), key -> new Finding(
                        FindingStatus.UNVERIFIED,
                        target.spec(),
                        summaryWithoutActor(target.spec()),
                        0,
                        "A seed was created but ownercheck could not plan an attack; "
                                + "one or more query parameters may be unbound"));
            }

            List<Finding> findings = inScope.stream()
                    .map(target -> findingsByKey.get(target.key()))
                    .toList();
            AuditReport report = AuditReport.of(resolveAppName(), Instant.now(), findings);

            ReportWriter writer = new DefaultReportWriter();
            writer.write(report, reportDirectory);

            if (failOnVulnerabilities && report.hasVulnerabilities()) {
                throw new OwnerCheckFailureException(report, reportDirectory);
            }
            return report;
        }

        private boolean isInScope(DiscoveredEndpoint endpoint) {
            if (!endpoint.isAttackTarget()) {
                return false;
            }
            EndpointSpec spec = endpoint.spec();
            boolean ownerScoped = !spec.pathVariables().isEmpty()
                    || spec.queryParams().stream().anyMatch(ownerQueryParams::contains);
            if (!ownerScoped) {
                return false;
            }
            String path = spec.pathTemplate();
            boolean included = includePatterns.stream().anyMatch(pattern -> pathMatcher.match(pattern, path));
            if (!included) {
                return false;
            }
            return excludePatterns.stream().noneMatch(pattern -> pathMatcher.match(pattern, path));
        }

        private String publicEvidence(DiscoveredEndpoint target) {
            if (target.annotatedPublic()) {
                return target.publicReason();
            }
            for (PublicRule rule : publicRules) {
                if (rule.method() == target.spec().httpMethod()
                        && pathMatcher.match(rule.pattern(), target.spec().pathTemplate())) {
                    return "Explicitly allowlisted as public in OwnerCheck configuration ("
                            + rule.method() + " " + rule.pattern() + ")";
                }
            }
            return null;
        }

        private String resolveAppName() {
            if (appName != null) {
                return appName;
            }
            if (context != null) {
                String configured = context.getEnvironment().getProperty("spring.application.name");
                if (configured != null && !configured.isBlank()) {
                    return configured.trim();
                }
            }
            return DEFAULT_APP_NAME;
        }

        private static String summaryWithoutActor(EndpointSpec spec) {
            return spec.httpMethod() + " " + spec.pathTemplate();
        }
    }

    private record PublicRule(HttpMethod method, String pattern) {
    }

    private static HttpMethod parseMethod(String rawMethod) {
        String value = requireText(rawMethod, "method").toUpperCase(java.util.Locale.ROOT);
        try {
            return HttpMethod.valueOf(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "Unsupported HTTP method '" + rawMethod + "'. Expected one of " + Arrays.toString(HttpMethod.values()), e);
        }
    }

    private static String normalizePattern(String pattern) {
        String value = requireText(pattern, "path pattern");
        if (!value.startsWith("/")) {
            value = "/" + value;
        }
        return value;
    }

    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value.trim();
    }
}
