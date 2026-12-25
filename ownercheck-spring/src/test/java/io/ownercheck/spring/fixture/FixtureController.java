package io.ownercheck.spring.fixture;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import io.ownercheck.spring.junit.PublicEndpoint;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Fixture with several deliberately vulnerable read endpoints. Different path groups
 * isolate the seeding tier under test:
 *
 * <ul>
 *   <li>{@code /api/secrets/**} and {@code /api/location/**}: automatic Tier 2 seeding
 *       (JSON id and Location header respectively)</li>
 *   <li>{@code /api/explicit/**}: only accepts a label supplied by {@code .seed(...)}</li>
 *   <li>{@code /api/annotated/**}: only accepts a label supplied by {@code @OwnerSeed}</li>
 *   <li>{@code /api/direct/**}: preseeded record requiring a direct SeededResource,
 *       verified by a User A GET before attacking</li>
 *   <li>{@code /api/direct-missing/**}: GET that returns 404 for a direct seed that should
 *       fail User A verification</li>
 *   <li>{@code /api/direct-no-get/**}: mutation-only endpoint with no sibling GET, used to
 *       test direct seed verification failures</li>
 *   <li>{@code /api/unseeded/**}: no creator exists, so it must be UNVERIFIED</li>
 *   <li>{@code /api/notes}: owner-scoped query parameter seeding</li>
 *   <li>{@code /api/flagged/**}: owner-checked reads plus a vulnerable PUT whose DTO has
 *       only a server-controlled field, so automatic attack payload synthesis fails</li>
 *   <li>{@code /api/renamable/**}: owner-checked reads plus a vulnerable PUT used to show
 *       that an explicit attack body overrides automatic payload synthesis</li>
 *   <li>{@code /api/tickets/**} and {@code /api/receipts/**}: creators returning alternate
 *       id keys ({@code uuid}, {@code orderId})</li>
 *   <li>{@code /api/wrapped/**}: creator returning a nested id, requiring {@code .idPath}</li>
 *   <li>{@code /api/composite/**}: creator and route requiring several bindings from one
 *       response, exercised with {@code .idBindings}</li>
 *   <li>{@code /api/validated/**}: creator whose DTO uses bean validation, a required
 *       discriminator, and snake_case Jackson naming</li>
 *   <li>{@code /api/bad-constraints/**}: creator whose DTO has unsatisfiable constraints,
 *       producing an honest {@code UNVERIFIED} finding</li>
 *   <li>{@code /api/queries/**}: creator requiring query parameters, used to test safe
 *       Tier 2 defaults and omission of optional query parameters</li>
 *   <li>{@code /api/query-config/**}: creator requiring configured query parameters,
 *       exercised by Tier 1, Tier 2, and missing-parameter failures</li>
 *   <li>{@code /api/query-annotated/**}: creator whose query value comes from
 *       {@code @OwnerSeed(query = ...)}</li>
 *   <li>{@code /api/query-parents/**}: nested creator whose query parameter reuses the
 *       generated parent path binding</li>
 *   <li>{@code /api/query-scoped/**}: target query parameter bound from the creator's
 *       query value</li>
 *   <li>{@code /api/query-unsupported/**}: creator with a required query type Tier 2
 *       cannot synthesize</li>
 *   <li>{@code /api/nested-seed/**}: nested creator whose Tier 1 recipe body needs the
 *       generated parent id via a {@code {parentId}} placeholder</li>
 * </ul>
 */
@RestController
@RequestMapping("/api")
class FixtureController {

    private final AtomicLong ids = new AtomicLong(500);
    private final Map<Long, SecretResponse> secrets = new ConcurrentHashMap<>();
    private final Map<Long, NoteResponse> notes = new ConcurrentHashMap<>();
    private final Map<Long, FlaggedResponse> flagged = new ConcurrentHashMap<>();
    private final Map<Long, RenamableResponse> renamables = new ConcurrentHashMap<>();
    private final Map<String, TicketResponse> tickets = new ConcurrentHashMap<>();
    private final Map<Long, ReceiptResponse> receipts = new ConcurrentHashMap<>();
    private final Map<Long, WrappedItem> wrapped = new ConcurrentHashMap<>();
    private final Map<Long, CompositeResponse> composites = new ConcurrentHashMap<>();

    FixtureController() {
        secrets.put(900L, new SecretResponse(900L, "alice", "CANARY-DIRECT-SEED-900"));
        renamables.put(910L, new RenamableResponse(910L, "alice", "CANARY-DIRECT-MUTATION-910"));
    }

    @PostMapping(path = "/secrets", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createSecret(
            @RequestBody CreateSecretRequest body, HttpServletRequest request) {
        SecretResponse secret = create(FixtureAuth.requireUser(request), requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/secrets/" + secret.id())).body(secret);
    }

    @GetMapping("/secrets/{id}")
    SecretResponse getSecret(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE: ignores ownership
    }

    @PostMapping(path = "/location", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> createWithLocationOnly(
            @RequestBody CreateSecretRequest body, HttpServletRequest request) {
        SecretResponse secret = create(FixtureAuth.requireUser(request), requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/location/" + secret.id())).build();
    }

    @GetMapping("/location/{id}")
    SecretResponse getLocationSecret(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/explicit", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createExplicit(
            @RequestBody CreateSecretRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        String label = requireLabel(body == null ? null : body.label());
        if (!label.contains("EXPLICIT-OK")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Explicit seed label required");
        }
        SecretResponse secret = create(user, label);
        return ResponseEntity.created(URI.create("/api/explicit/" + secret.id())).body(secret);
    }

    @GetMapping("/explicit/{id}")
    SecretResponse getExplicit(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/annotated", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createAnnotated(
            @RequestBody CreateSecretRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        String label = requireLabel(body == null ? null : body.label());
        if (!label.contains("ANNOTATED-OK")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Annotated seed label required");
        }
        SecretResponse secret = create(user, label);
        return ResponseEntity.created(URI.create("/api/annotated/" + secret.id())).body(secret);
    }

    @GetMapping("/annotated/{id}")
    SecretResponse getAnnotated(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @GetMapping("/direct/{id}")
    SecretResponse getDirect(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE; preseeded id 900 belongs to alice
    }

    @GetMapping("/direct-missing/{id}")
    SecretResponse getDirectMissing(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }

    @PutMapping(path = "/direct-no-get/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    Map<String, Object> updateDirectNoGet(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return Map.of("id", id, "status", "ok");
    }

    @GetMapping("/unseeded/{id}")
    SecretResponse getUnseeded(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return new SecretResponse(id, "alice", "CANARY-UNSEEDED-FIXED");
    }

    @PostMapping(path = "/notes", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<NoteResponse> createNote(
            @RequestBody CreateNoteRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        String text = requireLabel(body == null ? null : body.text());
        NoteResponse note = new NoteResponse(ids.incrementAndGet(), user, text);
        notes.put(note.id(), note);
        return ResponseEntity.created(URI.create("/api/notes?noteId=" + note.id())).body(note);
    }

    @GetMapping("/notes")
    NoteResponse getNote(@RequestParam("noteId") long noteId, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return notes.get(noteId); // VULNERABLE: no owner check on the query-scoped lookup
    }

    @PostMapping(path = "/flagged", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<FlaggedResponse> createFlagged(
            @RequestBody CreateFlagRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        FlaggedResponse item = new FlaggedResponse(
                ids.incrementAndGet(), user, "OPEN", requireLabel(body == null ? null : body.name()));
        flagged.put(item.id(), item);
        return ResponseEntity.created(URI.create("/api/flagged/" + item.id())).body(item);
    }

    @GetMapping("/flagged/{id}")
    ResponseEntity<FlaggedResponse> getFlagged(@PathVariable long id, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        FlaggedResponse item = flagged.get(id);
        if (item == null || !item.ownerId().equals(user)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return ResponseEntity.ok(item);
    }

    @PutMapping(path = "/flagged/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    Map<String, Object> updateFlagged(
            @PathVariable long id, @RequestBody FlagUpdateRequest body, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        FlaggedResponse existing = flagged.get(id);
        if (existing == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        String status = requireLabel(body == null ? null : body.status());
        // VULNERABLE: any authenticated user may change another user's status.
        flagged.put(id, new FlaggedResponse(existing.id(), existing.ownerId(), status, existing.name()));
        return Map.of("id", id, "status", status);
    }

    @PostMapping(path = "/renamable", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<RenamableResponse> createRenamable(
            @RequestBody CreateRenameRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        RenamableResponse item = new RenamableResponse(
                ids.incrementAndGet(), user, requireLabel(body == null ? null : body.label()));
        renamables.put(item.id(), item);
        return ResponseEntity.created(URI.create("/api/renamable/" + item.id())).body(item);
    }

    @GetMapping("/renamable/{id}")
    ResponseEntity<RenamableResponse> getRenamable(@PathVariable long id, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        RenamableResponse item = renamables.get(id);
        if (item == null || !item.ownerId().equals(user)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return ResponseEntity.ok(item);
    }

    @PutMapping(path = "/renamable/{id}", consumes = MediaType.APPLICATION_JSON_VALUE)
    RenamableResponse rename(
            @PathVariable long id, @RequestBody RenameRequest body, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        RenamableResponse existing = renamables.get(id);
        if (existing == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        String label = requireLabel(body == null ? null : body.label());
        // VULNERABLE: any authenticated user may rename another user's record.
        RenamableResponse updated = new RenamableResponse(existing.id(), existing.ownerId(), label);
        renamables.put(id, updated);
        return updated;
    }

    @PostMapping(path = "/tickets", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<TicketResponse> createTicket(
            @RequestBody CreateTicketRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        TicketResponse ticket = new TicketResponse(
                "ticket-" + ids.incrementAndGet(), user, requireLabel(body == null ? null : body.title()));
        tickets.put(ticket.uuid(), ticket);
        return ResponseEntity.created(URI.create("/api/tickets/" + ticket.uuid())).body(ticket);
    }

    @GetMapping("/tickets/{ticketId}")
    TicketResponse getTicket(@PathVariable String ticketId, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return tickets.get(ticketId); // VULNERABLE: ignores ownership
    }

    @PostMapping(path = "/receipts", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<ReceiptResponse> createReceipt(
            @RequestBody CreateReceiptRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        ReceiptResponse receipt = new ReceiptResponse(
                ids.incrementAndGet(), user, requireLabel(body == null ? null : body.memo()));
        receipts.put(receipt.orderId(), receipt);
        return ResponseEntity.created(URI.create("/api/receipts/" + receipt.orderId())).body(receipt);
    }

    @GetMapping("/receipts/{receiptId}")
    ReceiptResponse getReceipt(@PathVariable long receiptId, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return receipts.get(receiptId); // VULNERABLE: ignores ownership
    }

    @PostMapping(path = "/wrapped", consumes = MediaType.APPLICATION_JSON_VALUE)
    Map<String, Object> createWrapped(
            @RequestBody CreateWrappedRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        WrappedItem item = new WrappedItem(
                ids.incrementAndGet(), user, requireLabel(body == null ? null : body.note()));
        wrapped.put(item.id(), item);
        return Map.of("data", Map.of("item", item));
    }

    @GetMapping("/wrapped/{id}")
    WrappedItem getWrapped(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return wrapped.get(id); // VULNERABLE: ignores ownership
    }

    @PostMapping(path = "/composite", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Map<String, Object>> createComposite(
            @RequestBody CreateCompositeRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        long id = ids.incrementAndGet();
        CompositeResponse item = new CompositeResponse(
                id, user, requireLabel(body == null ? null : body.label()), "tenant-a", "scope-a");
        composites.put(id, item);
        Map<String, Object> payload = Map.of("data", Map.of(
                "recordId", id, "tenantId", item.tenantId(), "scopeId", item.scopeId()));
        return ResponseEntity.created(URI.create("/api/composite/" + id)).body(payload);
    }

    @GetMapping("/composite/{id}")
    CompositeResponse getComposite(
            @PathVariable long id,
            @RequestParam("tenantId") String tenantId,
            @RequestParam("scopeId") String scopeId,
            HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return composites.get(id); // VULNERABLE: ignores ownership and the extra query parameters
    }

    @PostMapping(path = "/validated", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createValidated(
            @RequestBody CreateValidatedRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (body == null || body.displayName() == null || body.displayName().isBlank()
                || body.type() == null || body.type().isBlank()
                || body.shortCode() == null || body.shortCode().length() > 12
                || body.quantity() < 2) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "validated payload required");
        }
        SecretResponse secret = create(user, body.displayName() + ":" + body.shortCode());
        return ResponseEntity.created(URI.create("/api/validated/" + secret.id())).body(secret);
    }

    @GetMapping("/validated/{id}")
    SecretResponse getValidated(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/bad-constraints", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createBadConstraint(
            @RequestBody CreateBadConstraintRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.name()));
        return ResponseEntity.created(URI.create("/api/bad-constraints/" + secret.id())).body(secret);
    }

    @GetMapping("/bad-constraints/{id}")
    SecretResponse getBadConstraint(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id);
    }

    @PostMapping(path = "/queries", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryDefault(
            @RequestBody CreateSecretRequest body,
            @RequestParam("tenantId") String tenantId,
            @RequestParam("priority") int priority,
            @RequestParam(name = "note", required = false) String note,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (!"ownercheck".equals(tenantId) || priority != 1 || note != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "creator query defaults were not sent");
        }
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/queries/" + secret.id())).body(secret);
    }

    @GetMapping("/queries/{id}")
    SecretResponse getQueryDefault(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/query-config", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryConfig(
            @RequestBody CreateSecretRequest body,
            @RequestParam("tenantId") String tenantId,
            @RequestParam(name = "tag", required = false) String tag,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (!"acme".equals(tenantId) || (tag != null && !"vip".equals(tag))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "configured query parameters required");
        }
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/query-config/" + secret.id())).body(secret);
    }

    @GetMapping("/query-config/{id}")
    SecretResponse getQueryConfig(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/query-annotated", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryAnnotated(
            @RequestBody CreateSecretRequest body,
            @RequestParam("tenantId") String tenantId,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (!"acme".equals(tenantId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "annotated query parameter required");
        }
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/query-annotated/" + secret.id())).body(secret);
    }

    @GetMapping("/query-annotated/{id}")
    SecretResponse getQueryAnnotated(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/query-parents", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryParent(
            @RequestBody CreateSecretRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/query-parents/" + secret.id())).body(secret);
    }

    @GetMapping("/query-parents/{id}")
    SecretResponse getQueryParent(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/query-parents/{parentId}/children", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryChild(
            @PathVariable long parentId,
            @RequestParam("parentId") long queryParentId,
            @RequestBody CreateSecretRequest body,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (parentId != queryParentId || !secrets.containsKey(parentId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "parent query binding mismatch");
        }
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(
                        URI.create("/api/query-parents/" + parentId + "/children/" + secret.id()))
                .body(secret);
    }

    @GetMapping("/query-parents/{parentId}/children/{id}")
    SecretResponse getQueryChild(
            @PathVariable long parentId,
            @PathVariable long id,
            HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/query-scoped", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryScoped(
            @RequestBody CreateSecretRequest body,
            @RequestParam("tenantId") String tenantId,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (tenantId == null || tenantId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "tenantId is required");
        }
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/query-scoped/" + secret.id())).body(secret);
    }

    @GetMapping("/query-scoped/{id}")
    SecretResponse getQueryScoped(
            @PathVariable long id,
            @RequestParam("tenantId") String tenantId,
            HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        if (tenantId == null || tenantId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "tenantId is required");
        }
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/query-unsupported", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createQueryUnsupported(
            @RequestBody CreateSecretRequest body,
            @RequestParam("filter") List<String> filter,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/query-unsupported/" + secret.id())).body(secret);
    }

    @GetMapping("/query-unsupported/{id}")
    SecretResponse getQueryUnsupported(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/nested-seed", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createNestedParent(
            @RequestBody CreateSecretRequest body, HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        SecretResponse secret = create(user, requireLabel(body == null ? null : body.label()));
        return ResponseEntity.created(URI.create("/api/nested-seed/" + secret.id())).body(secret);
    }

    @GetMapping("/nested-seed/{id}")
    SecretResponse getNestedParent(@PathVariable long id, HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(id); // VULNERABLE
    }

    @PostMapping(path = "/nested-seed/{parentId}/children", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<SecretResponse> createNestedChild(
            @PathVariable long parentId,
            @RequestBody CreateNestedChildRequest body,
            HttpServletRequest request) {
        String user = FixtureAuth.requireUser(request);
        if (body == null || body.parentId() != parentId || !secrets.containsKey(parentId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "parent id must match the nested path");
        }
        SecretResponse secret = create(user, requireLabel(body.label()));
        return ResponseEntity.created(
                        URI.create("/api/nested-seed/" + parentId + "/children/" + secret.id()))
                .body(secret);
    }

    @GetMapping("/nested-seed/{parentId}/children/{childId}")
    SecretResponse getNestedChild(
            @PathVariable long parentId,
            @PathVariable long childId,
            HttpServletRequest request) {
        FixtureAuth.requireUser(request);
        return secrets.get(childId); // VULNERABLE
    }

    @PublicEndpoint(reason = "Fixture public catalog")
    @GetMapping("/public/{id}")
    Map<String, Object> getPublic(@PathVariable long id) {
        return Map.of("id", id, "name", "Public fixture item");
    }

    private SecretResponse create(String ownerId, String label) {
        SecretResponse secret = new SecretResponse(ids.incrementAndGet(), ownerId, label);
        secrets.put(secret.id(), secret);
        return secret;
    }

    private static String requireLabel(String label) {
        if (label == null || label.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "label is required");
        }
        return label;
    }

    record CreateSecretRequest(String label) {
    }

    record SecretResponse(long id, String ownerId, String label) {
    }

    record CreateNoteRequest(String text) {
    }

    record NoteResponse(long id, String ownerId, String text) {
    }

    record CreateFlagRequest(String name) {
    }

    record FlagUpdateRequest(String status) {
    }

    record FlaggedResponse(long id, String ownerId, String status, String name) {
    }

    record CreateRenameRequest(String label) {
    }

    record RenameRequest(String label) {
    }

    record RenamableResponse(long id, String ownerId, String label) {
    }

    record CreateTicketRequest(String title) {
    }

    record TicketResponse(String uuid, String ownerId, String title) {
    }

    record CreateReceiptRequest(String memo) {
    }

    record ReceiptResponse(long orderId, String ownerId, String memo) {
    }

    record CreateWrappedRequest(String note) {
    }

    record WrappedItem(long id, String ownerId, String note) {
    }

    record CreateCompositeRequest(String label) {
    }

    record CompositeResponse(long id, String ownerId, String label, String tenantId, String scopeId) {
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    record CreateValidatedRequest(
            @NotBlank String displayName,
            @NotNull String type,
            @Size(max = 12) String shortCode,
            @Min(2) int quantity) {
    }

    record CreateBadConstraintRequest(@Size(min = 5, max = 2) String name) {
    }

    record CreateNestedChildRequest(long parentId, String label) {
    }
}
