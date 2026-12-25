package io.ownercheck.samples.vulnerable;

import io.ownercheck.spring.junit.PublicEndpoint;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

/** Intentionally public catalog route; it must not be reported as a leak. */
@RestController
@RequestMapping("/api/products")
class CatalogController {

    private static final Map<Long, ProductResponse> PRODUCTS = Map.of(
            1L, new ProductResponse(1L, "Demo Widget", "A widget anyone may view"),
            2L, new ProductResponse(2L, "Demo Gadget", "A gadget anyone may view"),
            3L, new ProductResponse(3L, "Demo Gizmo", "A gizmo anyone may view"));

    @PublicEndpoint(reason = "Product catalog is intentionally readable by everyone")
    @GetMapping("/{id}")
    ProductResponse getProduct(@PathVariable long id) {
        ProductResponse product = PRODUCTS.get(id);
        if (product == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Product not found");
        }
        return product;
    }

    record ProductResponse(long id, String name, String description) {
    }
}
