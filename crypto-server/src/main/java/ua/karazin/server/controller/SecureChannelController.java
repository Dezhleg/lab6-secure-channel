package ua.karazin.server.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.model.EncryptedMessageRequest;
import ua.karazin.crypto.model.EncryptedMessageResponse;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.model.SessionHandshakeRequest;
import ua.karazin.crypto.model.SessionSetupData;
import ua.karazin.crypto.service.IAesService;
import ua.karazin.crypto.service.IIntegrityService;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.server.storage.InMemoryStorage;
import ua.karazin.server.storage.SessionInfo;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/secure-channel")
public class SecureChannelController {

    private final IRsaService rsaService;
    private final IAesService aesService;
    private final IIntegrityService integrityService;
    private final InMemoryStorage storage;
    private final ObjectMapper mapper = new ObjectMapper();

    public SecureChannelController(
            IRsaService rsaService,
            IAesService aesService,
            IIntegrityService integrityService,
            InMemoryStorage storage) {
        this.rsaService = rsaService;
        this.aesService = aesService;
        this.integrityService = integrityService;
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
            @RequestBody SessionHandshakeRequest handshakeRequest) {
        try {
            RsaKeys rsaKeys = storage.getRsaKeys(rsaId);
            if (rsaKeys == null) {
                return ResponseEntity.badRequest().body("Unknown x-rsa-id");
            }

            String json = rsaService.decrypt(rsaKeys.getPrivateKey(), handshakeRequest.getEncryptedSessionData());
            SessionSetupData setup = mapper.readValue(json, SessionSetupData.class);

            SessionInfo info = storage.saveSession(
                    setup.getSessionId(),
                    new AesKey(setup.getKey(), setup.getIv()),
                    handshakeRequest.getClientPublicKey(),
                    rsaId
            );

            System.out.println("[Server] Saved session: " + setup.getSessionId()
                    + " (RSA ID: " + rsaId + ", Expires UTC: " + info.getExpiredAt() + ")");
            return ResponseEntity.ok("Session established");
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Session error: " + e.getMessage());
        }
    }

    @PostMapping("/message")
    public ResponseEntity<?> receiveMessage(
            @RequestHeader("x-session-id") String sessionId,
            @RequestBody EncryptedMessageRequest request) {
        try {
            SessionInfo session = storage.getSessionInfo(sessionId);
            if (session == null) {
                return ResponseEntity.status(401).body("Session not found");
            }

            String originalText = aesService.decrypt(session.getAesKey(), request.getEncryptedMessage());

            // Verify SHA-256 hash and RSA digital signature
            boolean hashValid = integrityService.verifySha256(originalText, request.getPayloadHash());
            boolean sigValid = integrityService.verifySignature(
                    session.getClientPublicKey(),
                    originalText,
                    request.getDigitalSignature()
            );

            if (!hashValid || !sigValid) {
                System.out.println("[Server] INTEGRITY VIOLATION in session " + sessionId
                        + " (hashValid=" + hashValid + ", sigValid=" + sigValid + ")");
                return ResponseEntity.badRequest().body("Integrity check failed: invalid hash or digital signature");
            }

            // Server always works with UTC time
            String serverTimeUtc = Instant.now().toString();
            String replyText = originalText + ". Received (UTC): " + serverTimeUtc;

            RsaKeys serverRsaKeys = storage.getRsaKeys(session.getServerRsaId());
            String replyHash = integrityService.computeSha256(replyText);
            String replySignature = integrityService.sign(serverRsaKeys.getPrivateKey(), replyText);
            String encryptedReply = aesService.encrypt(session.getAesKey(), replyText);

            System.out.println("[Server] Session " + sessionId + " [Integrity OK] -> " + replyText);

            EncryptedMessageResponse response = new EncryptedMessageResponse(
                    encryptedReply,
                    replyHash,
                    replySignature,
                    serverTimeUtc
            );
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Message error: " + e.getMessage());
        }
    }
}
