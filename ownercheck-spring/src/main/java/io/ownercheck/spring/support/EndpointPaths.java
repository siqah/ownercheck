package io.ownercheck.spring.support;

import java.util.Objects;

/** Normalizes endpoint path templates used as registry keys. */
public final class EndpointPaths {

    private EndpointPaths() {
    }

    /**
     * Trims the path, adds a leading slash when missing, and removes trailing slashes
     * (except for the root path itself).
     */
    public static String normalize(String pathTemplate) {
        Objects.requireNonNull(pathTemplate, "pathTemplate");
        String path = pathTemplate.trim();
        if (path.isEmpty()) {
            throw new IllegalArgumentException("Endpoint path must not be blank");
        }
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        while (path.length() > 1 && path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        return path;
    }
}
