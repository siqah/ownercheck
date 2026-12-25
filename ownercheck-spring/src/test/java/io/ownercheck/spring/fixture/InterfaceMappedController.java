package io.ownercheck.spring.fixture;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** Implements {@link InterfaceMappedApi} without repeating parameter annotations. */
@RestController
class InterfaceMappedController implements InterfaceMappedApi {

    private final AtomicLong ids = new AtomicLong(700);
    private final Map<Long, FixtureController.SecretResponse> secrets = new ConcurrentHashMap<>();

    @Override
    public ResponseEntity<FixtureController.SecretResponse> createIface(
            FixtureController.CreateSecretRequest body, HttpServletRequest request) {
        String owner = FixtureAuth.requireUser(request);
        String label = body == null || body.label() == null || body.label().isBlank()
                ? "missing"
                : body.label();
        FixtureController.SecretResponse secret =
                new FixtureController.SecretResponse(ids.incrementAndGet(), owner, label);
        secrets.put(secret.id(), secret);
        return ResponseEntity.created(URI.create("/api/iface/" + secret.id())).body(secret);
    }

    @Override
    public FixtureController.SecretResponse getIface(long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE: ignores ownership
    }

    @Override
    public FixtureController.SecretResponse getIfaceQuery(long ifaceId, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(ifaceId); // VULNERABLE: ignores ownership
    }
}
