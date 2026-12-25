package io.ownercheck.core.verify;

import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.MutationObservation;
import io.ownercheck.core.model.ResponseSnapshot;
import io.ownercheck.core.model.TestCase;

import java.util.Objects;
import java.util.Set;

/**
 * Evidence-based verification with a deliberately high bar for {@code VULNERABLE}.
 *
 * <ul>
 *   <li><b>GET</b> is vulnerable only when the response is 2xx <em>and</em> contains
 *       at least one unique User A canary in its body. A generic {@code 200 []} is
 *       never treated as a leak.</li>
 *   <li><b>PUT / PATCH / DELETE</b> are vulnerable when the response is 2xx and
 *       either an owner canary leaks in the body or a post-attack observation of
 *       User A's resource proves its state changed. A bare 2xx is not proof.</li>
 *   <li><b>401 / 403 / 404</b> without a leak are {@code SAFE}.</li>
 *   <li>Anything inconclusive is {@code UNVERIFIED}, with the reason recorded.</li>
 * </ul>
 */
public final class DefaultLeakVerifier implements LeakVerifier {

    @Override
    public Finding verify(TestCase testCase, ResponseSnapshot response) {
        Objects.requireNonNull(testCase, "testCase");
        Objects.requireNonNull(response, "response");

        return switch (testCase.endpoint().httpMethod()) {
            case GET -> verifyRead(testCase, response);
            case PUT, PATCH, DELETE -> verifyMutation(testCase, response);
            case POST -> finding(
                    FindingStatus.UNVERIFIED,
                    testCase,
                    response.httpStatus(),
                    "POST endpoints are not attacked as targets in v1");
        };
    }

    private static Finding verifyRead(TestCase testCase, ResponseSnapshot response) {
        int status = response.httpStatus();
        if (response.successful()) {
            String canary = leakedCanary(testCase.resource().canaryValues(), response.body());
            if (canary != null) {
                return finding(
                        FindingStatus.VULNERABLE,
                        testCase,
                        status,
                        "Owner canary '" + canary + "' was present in the HTTP " + status + " response to User B");
            }
            return finding(
                    FindingStatus.SAFE,
                    testCase,
                    status,
                    "HTTP " + status + " contained no owner canary; no cross-user data leak was observed");
        }
        if (isBlocked(status)) {
            return finding(FindingStatus.SAFE, testCase, status, "User B was blocked with HTTP " + status);
        }
        return finding(
                FindingStatus.UNVERIFIED,
                testCase,
                status,
                "Unexpected HTTP " + status + "; neither a data leak nor a clear authorization denial was observed");
    }

    private static Finding verifyMutation(TestCase testCase, ResponseSnapshot response) {
        int status = response.httpStatus();
        if (!response.successful()) {
            if (isBlocked(status)) {
                return finding(FindingStatus.SAFE, testCase, status, "User B was blocked with HTTP " + status);
            }
            return finding(
                    FindingStatus.UNVERIFIED,
                    testCase,
                    status,
                    "Mutating request returned unexpected HTTP " + status + "; no conclusion was possible");
        }

        String canary = leakedCanary(testCase.resource().canaryValues(), response.body());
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

    private static String leakedCanary(Set<String> canaries, String body) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        for (String canary : canaries) {
            if (canary != null && !canary.isBlank() && body.contains(canary)) {
                return canary;
            }
        }
        return null;
    }

    private static boolean isBlocked(int status) {
        return status == 401 || status == 403 || status == 404;
    }

    private static Finding finding(FindingStatus status, TestCase testCase, int httpStatus, String evidence) {
        return new Finding(status, testCase.endpoint(), testCase.requestSummary(), httpStatus, evidence);
    }
}
