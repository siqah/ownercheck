package io.ownercheck.samples.vulnerable;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** In-memory data store for the deliberately vulnerable sample. */
@Component
public class ShopStore {

    private final AtomicLong orderIds = new AtomicLong(100);
    private final AtomicLong itemIds = new AtomicLong(1000);
    private final Map<Long, ShopOrder> orders = new ConcurrentHashMap<>();
    private final Map<Long, ShopItem> items = new ConcurrentHashMap<>();

    public ShopOrder createOrder(String ownerId, String name) {
        ShopOrder order = new ShopOrder(orderIds.incrementAndGet(), ownerId, name);
        orders.put(order.id(), order);
        return order;
    }

    public Optional<ShopOrder> findOrder(long id) {
        return Optional.ofNullable(orders.get(id));
    }

    public java.util.List<ShopOrder> listOrders() {
        return java.util.List.copyOf(orders.values());
    }

    public Optional<ShopOrder> replaceOrderName(long id, String name) {
        return Optional.ofNullable(orders.computeIfPresent(id,
                (key, existing) -> new ShopOrder(existing.id(), existing.ownerId(), name)));
    }

    public boolean deleteOrder(long id) {
        ShopOrder removed = orders.remove(id);
        if (removed == null) {
            return false;
        }
        items.values().removeIf(item -> item.orderId() == id);
        return true;
    }

    public ShopItem createItem(long orderId, String ownerId, String name) {
        ShopItem item = new ShopItem(itemIds.incrementAndGet(), orderId, ownerId, name);
        items.put(item.id(), item);
        return item;
    }

    public Optional<ShopItem> findItem(long itemId) {
        return Optional.ofNullable(items.get(itemId));
    }

    public Optional<ShopItem> replaceItemName(long itemId, String name) {
        return Optional.ofNullable(items.computeIfPresent(itemId,
                (key, existing) -> new ShopItem(existing.id(), existing.orderId(), existing.ownerId(), name)));
    }

    public boolean deleteItem(long itemId) {
        return items.remove(itemId) != null;
    }

    public record ShopOrder(long id, String ownerId, String name) {
    }

    public record ShopItem(long id, long orderId, String ownerId, String name) {
    }
}
