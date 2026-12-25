package io.ownercheck.samples.secure;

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
 * Properly owner-checked controller. A foreign resource is indistinguishable from a
 * missing one: both return 404, so User B cannot enumerate User A's ids.
 */
@RestController
@RequestMapping("/api/orders")
class OrderController {

    private final ShopStore store;

    OrderController(ShopStore store) {
        this.store = store;
    }

    @GetMapping
    java.util.List<OrderResponse> listOrders(HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        return store.listOrdersFor(user).stream().map(OrderController::toResponse).toList();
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

    @GetMapping("/{id}")
    OrderResponse getOrder(@PathVariable long id, HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        return toResponse(requireOwnedOrder(id, user));
    }

    @PutMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    OrderResponse updateOrder(
            @PathVariable long id,
            @RequestBody UpdateOrderRequest body,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(id, user);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopOrder updated = store.replaceOrderName(id, name)
                .orElseThrow(OrderController::notFound);
        return toResponse(updated);
    }

    @PatchMapping(path = "/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    OrderResponse patchOrder(
            @PathVariable long id,
            @RequestBody UpdateOrderRequest body,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(id, user);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopOrder updated = store.replaceOrderName(id, name)
                .orElseThrow(OrderController::notFound);
        return toResponse(updated);
    }

    @DeleteMapping("/{id}")
    ResponseEntity<Void> deleteOrder(@PathVariable long id, HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(id, user);
        store.deleteOrder(id);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{id}")
    ResponseEntity<Void> cancelOrder(@PathVariable long id, HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(id, user);
        store.deleteOrder(id);
        return ResponseEntity.noContent().build();
    }

    @PostMapping(path = "/{orderId}/items", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<ItemResponse> createItem(
            @PathVariable long orderId,
            @RequestBody CreateItemRequest body,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(orderId, user);
        String name = requireName(body == null ? null : body.name());
        ShopStore.ShopItem item = store.createItem(orderId, user, name);
        return ResponseEntity
                .created(URI.create("/api/orders/" + orderId + "/items/" + item.id()))
                .body(toResponse(item));
    }

    @PatchMapping(path = "/{orderId}/items/{itemId}", consumes = MediaType.APPLICATION_JSON_VALUE)
    ItemResponse patchItem(
            @PathVariable long orderId,
            @PathVariable long itemId,
            @RequestBody CreateItemRequest body,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(orderId, user);
        ShopStore.ShopItem item = store.findItem(itemId)
                .filter(found -> found.orderId() == orderId && found.ownerId().equals(user))
                .orElseThrow(OrderController::notFound);
        String name = requireName(body == null ? null : body.name());
        return toResponse(store.replaceItemName(item.id(), name).orElseThrow(OrderController::notFound));
    }

    @DeleteMapping("/{orderId}/items/{itemId}")
    ResponseEntity<Void> deleteItem(
            @PathVariable long orderId,
            @PathVariable long itemId,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(orderId, user);
        store.findItem(itemId)
                .filter(found -> found.orderId() == orderId && found.ownerId().equals(user))
                .orElseThrow(OrderController::notFound);
        store.deleteItem(itemId);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/{orderId}/items/{itemId}")
    ItemResponse getItem(
            @PathVariable long orderId,
            @PathVariable long itemId,
            HttpServletRequest request) {
        String user = AuthSupport.requireUser(request);
        requireOwnedOrder(orderId, user);
        ShopStore.ShopItem item = store.findItem(itemId)
                .filter(found -> found.orderId() == orderId && found.ownerId().equals(user))
                .orElseThrow(OrderController::notFound);
        return toResponse(item);
    }

    private ShopStore.ShopOrder requireOwnedOrder(long id, String user) {
        ShopStore.ShopOrder order = store.findOrder(id).orElseThrow(OrderController::notFound);
        if (!order.ownerId().equals(user)) {
            throw notFound();
        }
        return order;
    }

    private static String requireName(String name) {
        if (name == null || name.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "name is required");
        }
        return name;
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "Resource not found");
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
