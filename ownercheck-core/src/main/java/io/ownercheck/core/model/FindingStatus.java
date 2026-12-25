package io.ownercheck.core.model;

/** Outcome of one endpoint check. */
public enum FindingStatus {
    /** User B succeeded and owner data or owner state was demonstrably affected. */
    VULNERABLE,
    /** No cross-user leak was observed: the request was blocked, or state was unchanged. */
    SAFE,
    /** The developer explicitly declared the endpoint public. */
    PUBLIC_ALLOWED,
    /** ownercheck could not reach a trustworthy conclusion; the reason is in the evidence. */
    UNVERIFIED
}
