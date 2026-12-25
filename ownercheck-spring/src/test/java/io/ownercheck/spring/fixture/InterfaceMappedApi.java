package io.ownercheck.spring.fixture;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * OpenAPI-style contract: mapping and parameter annotations live on the interface,
 * not on the implementing controller.
 */
interface InterfaceMappedApi {

    @PostMapping("/api/iface")
    ResponseEntity<FixtureController.SecretResponse> createIface(
            @RequestBody FixtureController.CreateSecretRequest body,
            HttpServletRequest request);

    @GetMapping("/api/iface/{id}")
    FixtureController.SecretResponse getIface(@PathVariable long id, HttpServletRequest request);

    @GetMapping("/api/iface-query")
    FixtureController.SecretResponse getIfaceQuery(@RequestParam("ifaceId") long ifaceId, HttpServletRequest request);
}
