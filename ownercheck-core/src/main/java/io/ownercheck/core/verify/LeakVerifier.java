package io.ownercheck.core.verify;

import io.ownercheck.core.model.Finding;
import io.ownercheck.core.model.ResponseSnapshot;
import io.ownercheck.core.model.TestCase;

/** Turns one attack response and its observations into an evidence-backed finding. */
public interface LeakVerifier {

    Finding verify(TestCase testCase, ResponseSnapshot response);
}
