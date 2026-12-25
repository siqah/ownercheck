package io.ownercheck.core.verify;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Finds owner or attacker canaries in a response body, including values that were
 * JSON-escaped or URL-encoded on the way out.
 */
public final class CanaryMatcher {

    private CanaryMatcher() {
    }

    /** Returns the first canary present in {@code body}, or {@code null}. */
    public static String firstMatch(Set<String> canaries, String body) {
        if (canaries == null || canaries.isEmpty() || body == null || body.isEmpty()) {
            return null;
        }
        String jsonUnescaped = unescapeJson(body);
        String urlDecoded = urlDecode(body);
        String fullyDecoded = urlDecode(jsonUnescaped);
        for (String canary : canaries) {
            if (canary == null || canary.isBlank()) {
                continue;
            }
            if (contains(body, canary)
                    || contains(jsonUnescaped, canary)
                    || contains(urlDecoded, canary)
                    || contains(fullyDecoded, canary)) {
                return canary;
            }
        }
        return null;
    }

    public static boolean contains(String body, String canary) {
        return body != null && canary != null && !canary.isBlank() && body.contains(canary);
    }

    static String unescapeJson(String body) {
        StringBuilder out = new StringBuilder(body.length());
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c != '\\' || i + 1 >= body.length()) {
                out.append(c);
                continue;
            }
            char next = body.charAt(++i);
            switch (next) {
                case '"', '\\', '/' -> out.append(next);
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    if (i + 4 < body.length()) {
                        String hex = body.substring(i + 1, i + 5);
                        try {
                            out.append((char) Integer.parseInt(hex, 16));
                            i += 4;
                            break;
                        } catch (NumberFormatException ignored) {
                            out.append('\\').append('u');
                            break;
                        }
                    }
                    out.append('\\').append('u');
                }
                default -> out.append('\\').append(next);
            }
        }
        return out.toString();
    }

    private static String urlDecode(String body) {
        try {
            return URLDecoder.decode(body, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return body;
        }
    }
}
