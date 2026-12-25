package io.ownercheck.core.model;

/**
 * HTTP methods relevant to ownercheck.
 *
 * <p>{@code POST} endpoints are never attacked as targets in v1; they are used as
 * collection endpoints when ownercheck creates records for User A.</p>
 */
public enum HttpMethod {
    GET,
    POST,
    PUT,
    PATCH,
    DELETE
}
