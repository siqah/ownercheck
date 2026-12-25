package io.ownercheck.samples.vulnerable;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Minimal bearer-token authentication for the sample. Not production code. */
final class AuthSupport {

    static final String ALICE_TOKEN = "alice-token";
    static final String BOB_TOKEN = "bob-token";

    private AuthSupport() {
    }

    static String requireUser(HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith("Bearer ")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing bearer token");
        }
        String token = header.substring("Bearer ".length()).trim();
        return switch (token) {
            case ALICE_TOKEN -> "alice";
            case BOB_TOKEN -> "bob";
            default -> throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unknown bearer token");
        };
    }
}
