package io.ownercheck.core.model;

/**
 * Post-attack observation of User A's resource after a mutating request by User B.
 *
 * @param verified    whether ownercheck was able to observe User A's state after the attack
 * @param stateChanged whether the observed state was altered by User B's request
 * @param evidence    what was observed; included in the {@code VULNERABLE} evidence
 */
public record MutationObservation(boolean verified, boolean stateChanged, String evidence) {

    public MutationObservation {
        evidence = evidence == null ? "" : evidence;
    }

    /** The executor did not attempt (or could not make) a post-attack observation. */
    public static MutationObservation notObserved() {
        return new MutationObservation(false, false, "");
    }

    /** User A's state was observed and was not altered. */
    public static MutationObservation unchanged(String evidence) {
        return new MutationObservation(true, false, evidence);
    }

    /** User A's state was altered by User B's request. */
    public static MutationObservation changed(String evidence) {
        return new MutationObservation(true, true, evidence);
    }
}
