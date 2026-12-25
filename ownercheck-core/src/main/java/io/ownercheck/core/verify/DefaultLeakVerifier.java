package io.ownercheck.core.verify;

import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.MutationObservation;
import io.ownercheck.core.model.ResponseSnapshot;
import io.ownercheck.core.model.TestCase;

import java.util.Objects;
import java.util.Set;

/**
 * Evidence-based verification with a deliberately high bar for {@code VULNERABLE}.
 *
 * <ul>
 *   <li><b>GET</b> is vulnerable when the response is 2xx <em>and</em> contains
 *       at least one unique User A canary, or when User B's body matches User A's
 *       private representation of the same resource. A generic {@code 200 []} is
 *       never treated as a leak.</li>
 *   <li><b>PUT / PATCH / DELETE / POST-with-id</b> are vulnerable when the response
 *       is 2xx and either an owner canary leaks in the body or a post-attack
 *       observation of User A's resource proves its state changed. A bare 2xx is
 *       not proof.</li>
 *   <li>Configured denial statuses without a leak are {@code SAFE}.</li>
 *   <li>Anything inconclusive is {@code UNVERIFIED}, with the reason recorded.</li>
 * </ul>
 */
public final class DefaultLeakVerifier implements LeakVerifier {

    private final VerificationOptions options;

    public DefaultLeakVerifier() {
        this(VerificationOptions.defaults());
    }

    public DefaultLeakVerifier(VerificationOptions options) {
        this.options = Objects.requireNonNull(options, "options");
    }

    @Override
    public Finding verify(TestCase testCase, ResponseSnapshot response) {
        Objects.requireNonNull(testCase, "testCase");
        Objects.requireNonNull(response, "response");

        return switch (testCase.endpoint().httpMethod()) {
            case GET -> verifyRead(testCase, response);
            case PUT, PATCH, DELETE, POST -> verifyMutation(testCase, response);
        };
    }

    private Finding verifyRead(TestCase testCase, ResponseSnapshot response) {
        int status = response.httpStatus();
        if (response.successful()) {
            String canary = CanaryMatcher.firstMatch(testCase.resource().canaryValues(), response.body());
            if (canary != null) {
                return finding(
                        FindingStatus.VULNERABLE,
                        testCase,
                        status,
                        "Owner canary '" + canary + "' was present in the HTTP " + status + " response to User B");
            }
            String structured = structuredLeak(testCase, response);
            if (structured != null) {
                return finding(FindingStatus.VULNERABLE, testCase, status, structured);
            }
            return finding(
                    FindingStatus.SAFE,
                    testCase,
                    status,
                    "HTTP " + status + " contained no owner canary; no cross-user data leak was observed");
        }
        if (options.isDenial(status)) {
            return finding(FindingStatus.SAFE, testCase, status, "User B was blocked with HTTP " + status);
        }
        return finding(
                FindingStatus.UNVERIFIED,
                testCase,
                status,
                "Unexpected HTTP " + status + "; neither a data leak nor a clear authorization denial was observed");
    }

    private Finding verifyMutation(TestCase testCase, ResponseSnapshot response) {
        int status = response.httpStatus();
        if (!response.successful()) {
            if (options.isDenial(status)) {
                return finding(FindingStatus.SAFE, testCase, status, "User B was blocked with HTTP " + status);
            }
            return finding(
                    FindingStatus.UNVERIFIED,
                    testCase,
                    status,
                    "Mutating request returned unexpected HTTP " + status + "; no conclusion was possible");
        }

        String canary = CanaryMatcher.firstMatch(testCase.resource().canaryValues(), response.body());
        if (canary != null) {
            return finding(
                    FindingStatus.VULNERABLE,
                    testCase,
                    status,
                    "Owner canary '" + canary + "' was present in the HTTP " + status + " response to User B");
        }

        MutationObservation observation = response.mutation();
        if (!observation.verified()) {
            String suffix = observation.evidence().isBlank() ? "" : " (" + observation.evidence() + ")";
            return finding(
                    FindingStatus.UNVERIFIED,
                    testCase,
                    status,
                    "Mutating request returned HTTP " + status
                            + ", but User A's post-attack state could not be observed" + suffix);
        }
        if (observation.stateChanged()) {
            String evidence = observation.evidence().isBlank()
                    ? "User A's resource state changed after User B's HTTP " + status + " request"
                    : observation.evidence();
            return finding(FindingStatus.VULNERABLE, testCase, status, evidence);
        }
        String suffix = observation.evidence().isBlank() ? "" : ": " + observation.evidence();
        return finding(
                FindingStatus.SAFE,
                testCase,
                status,
                "HTTP " + status + " from User B, but User A's state was observed unchanged" + suffix);
    }

    /**
     * User B received the same private representation that User A can read, even if
     * the canary field itself was omitted from User B's copy.
     */
    private static String structuredLeak(TestCase testCase, ResponseSnapshot response) {
        String baseline = response.ownerBaselineBody();
        if (baseline.isBlank() || response.body().isBlank()) {
            return null;
        }
        String ownerCanary = CanaryMatcher.firstMatch(testCase.resource().canaryValues(), baseline);
        if (ownerCanary == null) {
            return null;
        }
        if (!normalize(baseline).equals(normalize(response.body()))) {
            return null;
        }
        return "User B's HTTP " + response.httpStatus()
                + " body matched User A's private representation of the same resource"
                + " (owner canary '" + ownerCanary + "' was present in User A's baseline)";
    }

    private static String normalize(String body) {
        return body.replaceAll("\\s+", " ").trim();
    }

    private static Finding finding(FindingStatus status, TestCase testCase, int httpStatus, String evidence) {
        return new Finding(status, testCase.endpoint(), testCase.requestSummary(), httpStatus, evidence);
    }
}
