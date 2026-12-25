package io.ownercheck.samples.vulnerable;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.net.URI;

/**
 * Deliberately vulnerable controller. Reads, updates, and deletes of
 * {@code /api/orders/{id}} authenticate the caller but never compare the order's owner
 * with the caller. The nested item read has the same planted BOLA bug.
 */
@RestController
@RequestMapping("/api/orders")
class OrderController {

    private final ShopStore store;

    OrderController(ShopStore store) {
        this.store = store;
    }

    /** VULNERABLE: lists every order, including other users' canaries. */
    @GetMapping
    java.util.List<OrderResponse> listOrders(HttpServletRequest request) {
        AuthSupport.requireUser(request);
        return store.listOrders().stream().map(OrderController::toResponse).toList();
    }

    @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<OrderResponse> createOrder(
            @RequestBody CreateOrderRequest body, HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopOrder order = store.createOrder(user, name);
        return ResponseEntity
                .created(URI.create("/api/orders/" + order.id()))
                .body(toResponse(order));
    }

    /** VULNERABLE: no ownership check. */
    @GetMapping("/{id}")
    OrderResponse getOrder(@PathVariable long id, HttpServletRequest request) {
        AuthSupport.requireUser(request);
        ShopStore.ShopOrder order = store.findOrder(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found"));
        return toResponse(order);
    }

    /** VULNERABLE: User B can overwrite User A's order. */
    @PutMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    OrderResponse updateOrder(
            @PathVariable long id,
            @RequestBody UpdateOrderRequest body,
            HttpServletRequest request) {
        AuthSupport.requireUser(request);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopOrder updated = store.replaceOrderName(id, name)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found"));
        return toResponse(updated);
    }

    /** VULNERABLE: User B can patch User A's order. */
    @PatchMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    OrderResponse patchOrder(
            @PathVariable long id,
            @RequestBody UpdateOrderRequest body,
            HttpServletRequest request) {
        AuthSupport.requireUser(request);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopOrder updated = store.replaceOrderName(id, name)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found"));
        return toResponse(updated);
    }

    /** VULNERABLE: User B can cancel User A's order by foreign id. */
    @PostMapping("/{id}")
    ResponseEntity<Void> cancelOrder(@PathVariable long id, HttpServletRequest request) {
        AuthSupport.requireUser(request);
        if (!store.deleteOrder(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found");
        }
        return ResponseEntity.noContent().build();
    }

    /** VULNERABLE: User B can delete User A's order. */
    @DeleteMapping("/{id}")
    ResponseEntity<Void> deleteOrder(@PathVariable long id, HttpServletRequest request) {
        AuthSupport.requireUser(request);
        if (!store.deleteOrder(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found");
        }
        return ResponseEntity.noContent().build();
    }

    @PostMapping(path = "/{orderId}/items", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<ItemResponse> createItem(
            @PathVariable long orderId,
            @RequestBody CreateItemRequest body,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        ShopStore.ShopOrder order = store.findOrder(orderId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found"));
        if (!order.ownerId().equals(user)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Order not found");
        }
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopItem item = store.createItem(orderId, user, name);
        return ResponseEntity
                .created(URI.create("/api/orders/" + orderId + "/items/" + item.id()))
                .body(toResponse(item));
    }

    /** VULNERABLE: ignores both the caller and the {orderId} path segment. */
    @PatchMapping(path = "/{orderId}/items/{itemId}", consumes = MediaType.APPLICATION_JSON_VALUE)
    ItemResponse patchItem(
            @PathVariable long orderId,
            @PathVariable long itemId,
            @RequestBody CreateItemRequest body,
            HttpServletRequest request) {
        AuthSupport.requireUser(request);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopItem updated = store.replaceItemName(itemId, name)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Item not found"));
        return toResponse(updated);
    }

    /** VULNERABLE: ignores both the caller and the {orderId} path segment. */
    @DeleteMapping("/{orderId}/items/{itemId}")
    ResponseEntity<Void> deleteItem(
            @PathVariable long orderId,
            @PathVariable long itemId,
            HttpServletRequest request) {
        AuthSupport.requireUser(request);
        if (!store.deleteItem(itemId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Item not found");
        }
        return ResponseEntity.noContent().build();
    }

    /** VULNERABLE: ignores both the caller and the {orderId} path segment. */
    @GetMapping("/{orderId}/items/{itemId}")
    ItemResponse getItem(
            @PathVariable long orderId,
            @PathVariable long itemId,
            HttpServletRequest request) {
        AuthSupport.requireUser(request);
        ShopStore.ShopItem item = store.findItem(itemId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Item not found"));
        return toResponse(item);
    }

    private static String requireName(String name) {
        if (name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "name is required");
        }
        return name;
    }

    private static OrderResponse toResponse(ShopStore.ShopOrder order) {
        return new OrderResponse(order.id(), order.ownerId(), order.name());
    }

    private static ItemResponse toResponse(ShopStore.ShopItem item) {
        return new ItemResponse(item.id(), item.orderId(), item.ownerId(), item.name());
    }

    record CreateOrderRequest(String name) {
    }

    record UpdateOrderRequest(String name) {
    }

    record CreateItemRequest(String name) {
    }

    record OrderResponse(long id, String ownerId, String name) {
    }

    record ItemResponse(long id, long orderId, String ownerId, String name) {
    }
}
