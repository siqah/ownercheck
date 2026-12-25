package io.ownercheck.spring.attack;

import io.ownercheck.core.verify.VerificationOptions;
import io.ownercheck.spring.identity.IdentityProvider;

/** Runtime attack knobs passed from the {@code OwnerCheck} builder to the executor. */
public record AttackOptions(
        boolean followRedirects,
        boolean probeUnauthenticated,
        VerificationOptions verification,
        IdentityProvider anonymous) {

    public AttackOptions {
        verification = verification == null ? VerificationOptions.defaults() : verification;
        anonymous = anonymous == null ? request -> { } : anonymous;
    }

    public static AttackOptions defaults() {
        return new AttackOptions(false, false, VerificationOptions.defaults(), request -> { });
    }
}
