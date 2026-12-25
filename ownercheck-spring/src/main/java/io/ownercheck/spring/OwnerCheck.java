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
import io.ownercheck.core.report.ReportMerger;
import io.ownercheck.core.report.ReportWriter;
import io.ownercheck.core.verify.DefaultLeakVerifier;
import io.ownercheck.core.verify.VerificationOptions;
import io.ownercheck.spring.attack.AttackBodyRegistry;
import io.ownercheck.spring.attack.AttackOptions;
import io.ownercheck.spring.attack.MockMvcAttackExecutor;
import io.ownercheck.spring.data.DirectSeedVerifier;
import io.ownercheck.spring.data.IdExtractionConfig;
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

import java.nio.file.Files;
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
import java.util.function.Consumer;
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
 *     .idPath("data.item.id")
 *     .attackBody("PUT", "/api/orders/{id}", () -> Map.of("note", "OC-ATTACK-CANARY"))
 *     .reportTo(Path.of("target/ownercheck"))
 *     .failOnVulnerabilities(true)
 *     .failOnUnverified(true)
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
        private final IdExtractionConfig idExtraction = new IdExtractionConfig();
        private final AttackBodyRegistry attackBodyRegistry = new AttackBodyRegistry();
        private final Set<String> ownerQueryParams = new LinkedHashSet<>();
        private final List<PublicRule> publicRules = new ArrayList<>();
        private final List<Consumer<AuditReport>> afterAuditCallbacks = new ArrayList<>();

        private IdentityProvider userA;
        private String userAId = DEFAULT_USER_A_ID;
        private IdentityProvider userB;
        private String userBId = DEFAULT_USER_B_ID;
        private List<String> includePatterns = new ArrayList<>(List.of(DEFAULT_INCLUDE));
        private final List<String> excludePatterns = new ArrayList<>();
        private Path reportDirectory = Path.of("target", "ownercheck");
        private boolean reportDirectoryExplicit = false;
        private boolean failOnVulnerabilities = true;
        private boolean failOnUnverified = false;
        private boolean mergeReports = false;
        private boolean followRedirects = false;
        private boolean probePublic = false;
        private boolean probeUnauthenticated = false;
        private boolean includeCollectionLists = true;
        private Set<Integer> denialStatuses = VerificationOptions.DEFAULT_DENIAL_STATUSES;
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
         * Registers explicit query-parameter values for a POST creating endpoint. They
         * are sent when creating seeds through Tier 1 or Tier 2 and override query values
         * declared by {@code @OwnerSeed(query = ...)}.
         */
        public Builder seedQuery(String method, String pathTemplate, Map<String, String> queryParams) {
            seedRegistry.registerQuery(parseMethod(method), pathTemplate, queryParams);
            return this;
        }

        /**
         * Sets the default JSON path used to read the created id from a creation POST
         * response for every target, replacing the built-in key and {@code Location}
         * fallbacks. Supports dotted fields and array indexes such as
         * {@code data.item.id} or {@code data.items[0].id}.
         */
        public Builder idPath(String jsonPath) {
            idExtraction.defaultIdPath(jsonPath);
            return this;
        }

        /** Sets the id JSON path for one target path template, overriding the global default. */
        public Builder idPath(String pathTemplate, String jsonPath) {
            idExtraction.idPath(pathTemplate, jsonPath);
            return this;
        }

        /**
         * Maps target path-variable or query-parameter names to JSON paths in the
         * creating POST response, for routes that need more than one created value.
         */
        public Builder idBindings(String pathTemplate, Map<String, String> parameterToJsonPath) {
            idExtraction.bindings(pathTemplate, parameterToJsonPath);
            return this;
        }

        /**
         * Registers an explicit request body for a {@code PUT}, {@code PATCH}, or
         * {@code DELETE} attack on the given path template. The body is serialized as JSON
         * and sent as User B; strings containing {@code CANARY} (case-insensitive) or
         * starting with {@code OC-} become attacker canaries for follow-up verification.
         * An explicit body always wins over automatic payload synthesis.
         */
        public Builder attackBody(String method, String pathTemplate, Supplier<?> bodySupplier) {
            attackBodyRegistry.register(
                    parseMethod(method), pathTemplate, bodySupplier, "explicit .attackBody(...) registration");
            return this;
        }

        /** Scans the given object (usually the test instance) for {@code @OwnerAttack} methods. */
        public Builder attackBodyFrom(Object source) {
            attackBodyRegistry.registerFrom(source);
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
            this.reportDirectoryExplicit = true;
            return this;
        }

        /** True when {@link #reportTo(Path)} was called. Used by the JUnit extension. */
        public boolean reportDirectoryExplicit() {
            return reportDirectoryExplicit;
        }

        /**
         * When {@code true}, merge this run's findings into an existing JSON report in
         * the same directory instead of overwriting it. Defaults to {@code false}.
         */
        public Builder mergeReports(boolean merge) {
            this.mergeReports = merge;
            return this;
        }

        /** Follow HTTP 3xx {@code Location} responses, up to three hops. Defaults to {@code false}. */
        public Builder followRedirects(boolean follow) {
            this.followRedirects = follow;
            return this;
        }

        /**
         * Request allowlisted public endpoints as User B. A canary leak upgrades the
         * finding to {@code VULNERABLE}; otherwise it stays {@code PUBLIC_ALLOWED}.
         */
        public Builder probePublic(boolean probe) {
            this.probePublic = probe;
            return this;
        }

        /**
         * After the User B check, repeat the request with no credentials. An
         * unauthenticated canary leak is reported as {@code VULNERABLE}.
         */
        public Builder probeUnauthenticated(boolean probe) {
            this.probeUnauthenticated = probe;
            return this;
        }

        /**
         * Include collection GET lists such as {@code GET /api/orders}. Defaults to
         * {@code true}.
         */
        public Builder includeCollectionLists(boolean include) {
            this.includeCollectionLists = include;
            return this;
        }

        /** HTTP statuses treated as authorization denials. Defaults to 401, 403, and 404. */
        public Builder denyStatuses(int... statuses) {
            Objects.requireNonNull(statuses, "statuses");
            if (statuses.length == 0) {
                throw new IllegalArgumentException("denyStatuses requires at least one status");
            }
            Set<Integer> copy = new LinkedHashSet<>();
            for (int status : statuses) {
                copy.add(status);
            }
            this.denialStatuses = Set.copyOf(copy);
            return this;
        }

        /**
         * Whether {@link #run()} throws when at least one vulnerability is confirmed.
         * Defaults to {@code true}. Reports are written before the exception is thrown.
         */
        public Builder failOnVulnerabilities(boolean fail) {
            this.failOnVulnerabilities = fail;
            return this;
        }

        /**
         * Whether {@link #run()} throws when at least one in-scope endpoint is
         * {@code UNVERIFIED}. Defaults to {@code false} to preserve Phase 1 behavior;
         * enable it to make coverage gaps fail the run. Reports are written before the
         * exception is thrown.
         */
        public Builder failOnUnverified(boolean fail) {
            this.failOnUnverified = fail;
            return this;
        }

        /**
         * Registers a cleanup callback invoked once per {@link #run()} after both reports
         * are written and before configured failure gates throw. Callbacks run in
         * registration order and receive the completed report, or {@code null} if an
         * unexpected failure occurred before a report could be built. If cleanup throws
         * while an audit or gate failure is already propagating, the cleanup exception is
         * attached as suppressed so the original failure is preserved; if cleanup alone
         * fails, {@link #run()} throws an {@link IllegalStateException}.
         */
        public Builder afterAudit(Consumer<AuditReport> cleanup) {
            afterAuditCallbacks.add(Objects.requireNonNull(cleanup, "afterAudit cleanup"));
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
         *                                    {@code failOnVulnerabilities} is enabled, or if any
         *                                    endpoint is {@code UNVERIFIED} and
         *                                    {@code failOnUnverified} is enabled
         */
        public AuditReport run() {
            if (userA == null || userB == null) {
                throw new IllegalStateException("Both userA(...) and userB(...) identities must be configured");
            }

            AuditReport report = null;
            boolean cleanupRan = false;
            try {
                report = auditAndWriteReports();
                cleanupRan = true;
                RuntimeException cleanupFailure = runAfterAuditCallbacks(report);
                boolean vulnerabilityGate = failOnVulnerabilities && report.hasVulnerabilities();
                boolean unverifiedGate = failOnUnverified && report.unverifiedCount() > 0;
                OwnerCheckFailureException gateFailure = vulnerabilityGate || unverifiedGate
                        ? OwnerCheckFailureException.forGates(
                                report, reportDirectory, vulnerabilityGate, unverifiedGate)
                        : null;
                if (cleanupFailure != null) {
                    if (gateFailure != null) {
                        gateFailure.addSuppressed(cleanupFailure);
                        throw gateFailure;
                    }
                    throw new IllegalStateException("After-audit cleanup failed", cleanupFailure);
                }
                if (gateFailure != null) {
                    throw gateFailure;
                }
                return report;
            } catch (RuntimeException | Error e) {
                if (!cleanupRan) {
                    RuntimeException cleanupFailure = runAfterAuditCallbacks(report);
                    if (cleanupFailure != null && cleanupFailure != e) {
                        e.addSuppressed(cleanupFailure);
                    }
                }
                throw e;
            }
        }

        private AuditReport auditAndWriteReports() {
            List<DiscoveredEndpoint> allEndpoints = new SpringEndpointDiscovery(handlerMapping).discoverAll();
            List<DiscoveredEndpoint> inScope = allEndpoints.stream()
                    .filter(endpoint -> isInScope(endpoint, allEndpoints))
                    .toList();
            Map<String, DiscoveredEndpoint> endpointsByKey = new LinkedHashMap<>();
            for (DiscoveredEndpoint endpoint : inScope) {
                endpointsByKey.put(endpoint.key(), endpoint);
            }

            Map<String, Finding> findingsByKey = new LinkedHashMap<>();

            Map<String, String> publicEvidenceByKey = new LinkedHashMap<>();
            for (DiscoveredEndpoint target : inScope) {
                String publicEvidence = publicEvidence(target);
                if (publicEvidence != null) {
                    publicEvidenceByKey.put(target.key(), publicEvidence);
                    if (!probePublic) {
                        findingsByKey.put(target.key(), new Finding(
                                FindingStatus.PUBLIC_ALLOWED,
                                target.spec(),
                                summaryWithoutActor(target.spec()),
                                0,
                                publicEvidence));
                    }
                }
            }

            ObjectMapper objectMapper = new ObjectMapper();
            ThreeTierDataSeeder seeder = new ThreeTierDataSeeder(
                    mockMvc, objectMapper, seedRegistry, idExtraction, userAId, userA);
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
            VerificationOptions verification = new VerificationOptions(denialStatuses);
            MockMvcAttackExecutor executor = new MockMvcAttackExecutor(
                    mockMvc, userA, userB, new DefaultLeakVerifier(verification), allEndpoints, objectMapper,
                    attackBodyRegistry,
                    new AttackOptions(followRedirects, probeUnauthenticated, verification, request -> { }));
            DirectSeedVerifier seedVerifier = new DirectSeedVerifier(mockMvc, userA);
            for (TestCase testCase : plan) {
                DiscoveredEndpoint target = endpointsByKey.get(SpringEndpointDiscovery.endpointKey(testCase.endpoint()));
                if (target == null) {
                    continue;
                }
                String seedFailure = seedVerifier.verifyIfReadable(testCase.resource(), target, allEndpoints);
                if (seedFailure != null) {
                    findingsByKey.put(target.key(), new Finding(
                            FindingStatus.UNVERIFIED,
                            target.spec(),
                            summaryWithoutActor(target.spec()),
                            0,
                            "Seed could not be verified as User A before the attack: " + seedFailure));
                    continue;
                }
                Finding finding = executor.execute(testCase, target);
                String publicEvidence = publicEvidenceByKey.get(target.key());
                if (publicEvidence != null && finding.status() != FindingStatus.VULNERABLE) {
                    finding = new Finding(
                            FindingStatus.PUBLIC_ALLOWED,
                            target.spec(),
                            finding.requestSummary(),
                            finding.responseStatus(),
                            publicEvidence + "; probed as User B with HTTP " + finding.responseStatus()
                                    + " and no owner canary leak");
                }
                findingsByKey.put(target.key(), finding);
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
            if (mergeReports) {
                report = mergeWithExisting(report, objectMapper);
            }

            ReportWriter writer = new DefaultReportWriter();
            writer.write(report, reportDirectory);
            return report;
        }

        private AuditReport mergeWithExisting(AuditReport report, ObjectMapper objectMapper) {
            Path jsonPath = reportDirectory.resolve(DefaultReportWriter.JSON_FILE_NAME);
            if (!Files.exists(jsonPath)) {
                return report;
            }
            try {
                AuditReport existing = readReport(jsonPath, objectMapper);
                return ReportMerger.merge(existing, report);
            } catch (Exception e) {
                return report;
            }
        }

        private static AuditReport readReport(Path jsonPath, ObjectMapper objectMapper) throws Exception {
            var root = objectMapper.readTree(Files.readString(jsonPath));
            String appName = root.path("appName").asText("ownercheck");
            Instant timestamp = Instant.parse(root.path("generatedAt").asText(Instant.now().toString()));
            List<Finding> findings = new ArrayList<>();
            for (var node : root.path("findings")) {
                findings.add(new Finding(
                        FindingStatus.valueOf(node.path("status").asText()),
                        new EndpointSpec(
                                HttpMethod.valueOf(node.path("httpMethod").asText()),
                                node.path("pathTemplate").asText()),
                        node.path("requestSummary").asText(),
                        node.path("responseStatus").asInt(),
                        node.path("evidence").asText()));
            }
            return AuditReport.of(appName, timestamp, findings);
        }

        private RuntimeException runAfterAuditCallbacks(AuditReport report) {
            RuntimeException failure = null;
            for (Consumer<AuditReport> callback : List.copyOf(afterAuditCallbacks)) {
                try {
                    callback.accept(report);
                } catch (RuntimeException e) {
                    if (failure == null) {
                        failure = e;
                    } else if (failure != e) {
                        failure.addSuppressed(e);
                    }
                }
            }
            return failure;
        }

        private boolean isInScope(DiscoveredEndpoint endpoint, List<DiscoveredEndpoint> allEndpoints) {
            if (!endpoint.isAttackTarget()) {
                return false;
            }
            if (endpoint.spec().httpMethod() == HttpMethod.POST && !hasSiblingGet(endpoint, allEndpoints)) {
                return false;
            }
            EndpointSpec spec = endpoint.spec();
            boolean ownerScoped = !spec.pathVariables().isEmpty()
                    || spec.queryParams().stream().anyMatch(ownerQueryParams::contains)
                    || spec.queryParams().stream().anyMatch(OwnerCheck::looksLikeIdName)
                    || (includeCollectionLists && endpoint.isCollectionList());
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

        private static boolean hasSiblingGet(DiscoveredEndpoint endpoint, List<DiscoveredEndpoint> allEndpoints) {
            return allEndpoints.stream().anyMatch(candidate ->
                    candidate.spec().httpMethod() == HttpMethod.GET
                            && candidate.spec().pathTemplate().equals(endpoint.spec().pathTemplate()));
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

    private static boolean looksLikeIdName(String name) {
        return "id".equals(name) || name.endsWith("Id") || name.endsWith("_id");
    }

    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value.trim();
    }
}
