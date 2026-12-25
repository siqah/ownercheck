package io.ownercheck.spring.fixture;

import io.ownercheck.spring.junit.PublicEndpoint;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.net.URI;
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
 *   <li>{@code /api/direct/**}: preseeded record requiring a direct SeededResource</li>
 *   <li>{@code /api/unseeded/**}: no creator exists, so it must be UNVERIFIED</li>
 *   <li>{@code /api/notes}: owner-scoped query parameter seeding</li>
 * </ul>
 */
@RestController
@RequestMapping("/api")
class FixtureController {

    private final AtomicLong ids = new AtomicLong(500);
    private final Map<Long, SecretResponse> secrets = new ConcurrentHashMap<>();
    private final Map<Long, NoteResponse> notes = new ConcurrentHashMap<>();

    FixtureController() {
        secrets.put(900L, new SecretResponse(900L, "alice", "CANARY-DIRECT-SEED-900"));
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
}
