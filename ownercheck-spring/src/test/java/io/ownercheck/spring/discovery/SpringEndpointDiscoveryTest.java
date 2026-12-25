package io.ownercheck.spring.discovery;

import io.ownercheck.core.model.HttpMethod;
import io.ownercheck.spring.fixture.FixtureApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = FixtureApplication.class)
class SpringEndpointDiscoveryTest {

    @Autowired
    private RequestMappingHandlerMapping handlerMapping;

    @Test
    void discoversFixtureControllersAndSkipsFrameworkNoise() {
        SpringEndpointDiscovery discovery = new SpringEndpointDiscovery(handlerMapping);
        Set<String> keys = discovery.discoverAll().stream()
                .map(DiscoveredEndpoint::key)
                .collect(Collectors.toSet());

        assertTrue(keys.contains("GET /api/secrets/{id}"));
        assertTrue(keys.contains("POST /api/secrets"));
        assertFalse(keys.stream().anyMatch(key -> key.contains("/error")));
        assertTrue(discovery.discoverAll().stream()
                .anyMatch(endpoint -> endpoint.spec().httpMethod() == HttpMethod.GET
                        && endpoint.isAttackTarget()));
    }
}
