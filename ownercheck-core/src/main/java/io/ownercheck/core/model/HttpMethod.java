package io.ownercheck.core.model;

/**
 * HTTP methods relevant to ownercheck.
 *
 * <p>Collection {@code POST} endpoints without a resource id are used to create
 * records for User A. {@code POST} routes that accept a foreign resource id are
 * attacked as targets.</p>
 */
public enum HttpMethod {
    GET,
    POST,
    PUT,
    PATCH,
    DELETE
}
