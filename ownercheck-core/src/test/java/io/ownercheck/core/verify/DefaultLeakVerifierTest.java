package io.ownercheck.core.verify;

import io.ownercheck.core.model.EndpointSpec;
import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.FindingStatus;
import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.core.model.MutationObservation;
import io.ownercheck.core.model.ResponseSnapshot;
import io.ownercheck.core.model.SeededResource;
import io.ownercheck.core.model.TestCase;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultLeakVerifierTest {

    private static final String CANARY = "CANARY-ORDER-991";
    private final DefaultLeakVerifier verifier = new DefaultLeakVerifier();

    @Test
    void marksGetVulnerableOnlyWhenA2xxBodyContainsTheOwnerCanary() {
        Finding finding = verifier.verify(getCase(), ResponseSnapshot.of(200, "{\"id\":42,\"name\":\"" + CANARY + "\"}"));

        assertEquals(FindingStatus.VULNERABLE, finding.status());
        assertEquals(200, finding.responseStatus());
        assertEquals("GET /api/orders/42 as bob", finding.requestSummary());
        assertTrue(finding.evidence().contains(CANARY));
    }

    @Test
    void doesNotFlagA200WithAnEmptyListOrSharedFields() {
        Finding empty = verifier.verify(getCase(), ResponseSnapshot.of(200, "[]"));
        Finding shared = verifier.verify(getCase(), ResponseSnapshot.of(200, "{\"currency\":\"USD\",\"public\":true}"));

        assertEquals(FindingStatus.SAFE, empty.status());
        assertEquals(FindingStatus.SAFE, shared.status());
        assertTrue(empty.evidence().contains("no owner canary"));
    }

    @Test
    void treatsDeniedReadsAsSafe() {
        for (int status : new int[]{401, 403, 404}) {
            Finding finding = verifier.verify(getCase(), ResponseSnapshot.of(status, "{\"error\":\"denied\"}"));
            assertEquals(FindingStatus.SAFE, finding.status(), "HTTP " + status);
            assertTrue(finding.evidence().contains("blocked"));
        }
    }

    @Test
    void doesNotTrustACanaryInsideADeniedResponse() {
        Finding finding = verifier.verify(getCase(), ResponseSnapshot.of(403, CANARY));

        assertEquals(FindingStatus.SAFE, finding.status());
    }

    @Test
    void marksUnexpectedReadStatusesUnverified() {
        assertEquals(FindingStatus.UNVERIFIED, verifier.verify(getCase(), ResponseSnapshot.of(500, "boom")).status());
        assertEquals(FindingStatus.UNVERIFIED, verifier.verify(getCase(), ResponseSnapshot.of(400, "bad")).status());
        assertEquals(FindingStatus.UNVERIFIED, verifier.verify(getCase(), ResponseSnapshot.of(302, "")).status());
    }

    @Test
    void marksMutationVulnerableWhenPostAttackObservationProvesStateChanged() {
        TestCase testCase = mutationCase(HttpMethod.PUT);
        ResponseSnapshot snapshot = new ResponseSnapshot(
                200, "{\"id\":42}", Map.of(),
                MutationObservation.changed("User A's subsequent GET contained attacker canary 'OC-ATTACK-1'"));

        Finding finding = verifier.verify(testCase, snapshot);

        assertEquals(FindingStatus.VULNERABLE, finding.status());
        assertEquals("PUT /api/orders/42 as bob", finding.requestSummary());
        assertTrue(finding.evidence().contains("OC-ATTACK-1"));
    }

    @Test
    void marksDeleteVulnerableOnlyWhenDeletionIsObserved() {
        TestCase testCase = mutationCase(HttpMethod.DELETE);
        ResponseSnapshot changed = new ResponseSnapshot(
                204, "", Map.of(), MutationObservation.changed("User A's follow-up GET returned 404 after the resource existed before DELETE"));

        Finding finding = verifier.verify(testCase, changed);
        assertEquals(FindingStatus.VULNERABLE, finding.status());
        assertEquals(204, finding.responseStatus());
    }

    @Test
    void doesNotTreatABare2xxMutationAsAProvenLeak() {
        Finding unobserved = verifier.verify(mutationCase(HttpMethod.DELETE), ResponseSnapshot.of(204, ""));
        Finding unchanged = verifier.verify(
                mutationCase(HttpMethod.PATCH),
                new ResponseSnapshot(200, "{\"id\":42}", Map.of(), MutationObservation.unchanged("User A still reads the original value")));

        assertEquals(FindingStatus.UNVERIFIED, unobserved.status());
        assertTrue(unobserved.evidence().contains("could not be observed"));
        assertEquals(FindingStatus.SAFE, unchanged.status());
        assertTrue(unchanged.evidence().contains("unchanged"));
    }

    @Test
    void treatsOwnerCanaryInASuccessfulMutationResponseAsAVulnerability() {
        ResponseSnapshot snapshot = new ResponseSnapshot(
                200, "{\"name\":\"" + CANARY + "\"}", Map.of(), MutationObservation.unchanged("ignored for this case"));

        Finding finding = verifier.verify(mutationCase(HttpMethod.PUT), snapshot);

        assertEquals(FindingStatus.VULNERABLE, finding.status());
        assertTrue(finding.evidence().contains(CANARY));
    }

    @Test
    void treatsBlockedMutationsAsSafeAndPrivilegedSuccessfulMutationsAsUnverified() {
        assertEquals(FindingStatus.SAFE,
                verifier.verify(mutationCase(HttpMethod.PUT), ResponseSnapshot.of(403, "")).status());
        assertEquals(FindingStatus.UNVERIFIED,
                verifier.verify(mutationCase(HttpMethod.DELETE), ResponseSnapshot.of(500, "boom")).status());
    }

    @Test
    void refusesToAttackPostEndpoints() {
        EndpointSpec post = new EndpointSpec(HttpMethod.POST, "/api/orders/{id}/cancel");
        TestCase testCase = new TestCase(post, new SeededResource(post, "alice", "42", Set.of(CANARY)), "bob");

        Finding finding = verifier.verify(testCase, ResponseSnapshot.of(200, CANARY));

        assertEquals(FindingStatus.UNVERIFIED, finding.status());
        assertTrue(finding.evidence().contains("POST"));
    }

    private static TestCase getCase() {
        EndpointSpec endpoint = new EndpointSpec(HttpMethod.GET, "/api/orders/{id}");
        return new TestCase(endpoint, new SeededResource(endpoint, "alice", "42", Set.of(CANARY)), "bob");
    }

    private static TestCase mutationCase(HttpMethod method) {
        EndpointSpec endpoint = new EndpointSpec(method, "/api/orders/{id}");
        return new TestCase(endpoint, new SeededResource(endpoint, "alice", "42", Set.of(CANARY)), "bob");
    }
}
