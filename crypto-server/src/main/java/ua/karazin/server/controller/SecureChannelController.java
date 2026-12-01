package ua.karazin.server.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.model.SessionSetupData;
import ua.karazin.crypto.service.IAesService;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.server.storage.InMemoryStorage;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

@RestController
@RequestMapping("/api/secure-channel")
public class SecureChannelController {

    private final IRsaService rsaService;
    private final IAesService aesService;
    private final InMemoryStorage storage;
    private final ObjectMapper mapper = new ObjectMapper();

    public SecureChannelController(IRsaService rsaService, IAesService aesService, InMemoryStorage storage) {
        this.rsaService = rsaService;
        this.aesService = aesService;
        this.storage = storage;
    }

    @GetMapping("/public-key")
    public ResponseEntity<String> getRandomPublicKey() {
        Map.Entry<Integer, RsaKeys> entry = storage.getRandomRsaKey();
        HttpHeaders headers = new HttpHeaders();
        headers.add("x-rsa-id", String.valueOf(entry.getKey()));
        return ResponseEntity.ok()
                .headers(headers)
                .body(entry.getValue().getPublicKey());
    }

    @PostMapping("/session")
    public ResponseEntity<String> createSession(
            @RequestHeader("x-rsa-id") int rsaId,
            @RequestBody String encryptedPayload) {
        try {
            RsaKeys rsaKeys = storage.getRsaKeys(rsaId);
            if (rsaKeys == null) {
                return ResponseEntity.badRequest().body("Unknown x-rsa-id");
            }

            // decrypt aes key with private rsa key
            String json = rsaService.decrypt(rsaKeys.getPrivateKey(), encryptedPayload);
            SessionSetupData setup = mapper.readValue(json, SessionSetupData.class);

            storage.saveSession(setup.getSessionId(), new AesKey(setup.getKey(), setup.getIv()));
            System.out.println("[Server] Saved session: " + setup.getSessionId() + " (RSA ID: " + rsaId + ")");
            return ResponseEntity.ok("Session established");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Session error: " + e.getMessage());
        }
    }

    @PostMapping("/message")
    public ResponseEntity<String> receiveMessage(
            @RequestHeader("x-session-id") String sessionId,
            @RequestBody String encryptedMessage) {
        try {
            AesKey aesKey = storage.getSession(sessionId);
            if (aesKey == null) {
                return ResponseEntity.badRequest().body("Session not found");
            }

            String originalText = aesService.decrypt(aesKey, encryptedMessage);
            String now = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            String reply = originalText + ". Received: " + now;

            System.out.println("[Server] Session " + sessionId + " -> " + reply);
            String encryptedReply = aesService.encrypt(aesKey, reply);
            return ResponseEntity.ok(encryptedReply);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Message error: " + e.getMessage());
        }
    }
}
