package io.ownercheck.spring.fixture;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

final class FixtureAuth {

    static final String ALICE_TOKEN = "alice-token";
    static final String BOB_TOKEN = "bob-token";

    private FixtureAuth() {
    }

    static String requireUser(HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header == null || !header.startsWith("Bearer ")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing bearer token");
        }
        return switch (header.substring("Bearer ".length()).trim()) {
            case ALICE_TOKEN -> "alice";
            case BOB_TOKEN -> "bob";
            default -> throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unknown bearer token");
        };
    }
}
