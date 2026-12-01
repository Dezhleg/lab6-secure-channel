package ua.karazin.server.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import ua.karazin.crypto.model.SessionSummary;
import ua.karazin.server.storage.InMemoryStorage;

import java.util.List;

@RestController
@RequestMapping("/api/sessions")
public class SessionsController {

    private final InMemoryStorage storage;

    public SessionsController(InMemoryStorage storage) {
        this.storage = storage;
    }

    @GetMapping
    public ResponseEntity<List<SessionSummary>> getSessions() {
        return ResponseEntity.ok(storage.getAllSessions());
    }
}
