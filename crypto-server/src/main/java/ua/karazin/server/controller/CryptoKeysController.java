package ua.karazin.server.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.server.storage.InMemoryStorage;

@RestController
@RequestMapping("/api/crypto-keys")
public class CryptoKeysController {

    private final IRsaService rsaService;
    private final InMemoryStorage storage;

    public CryptoKeysController(IRsaService rsaService, InMemoryStorage storage) {
        this.rsaService = rsaService;
        this.storage = storage;
    }

    @PostMapping("/generate/rsa-keys")
    public ResponseEntity<?> generateRsaKeys() {
        try {
            RsaKeys keys = rsaService.generateCryptoKeys();
            int id = storage.saveRsaKeys(keys);
            return ResponseEntity.ok(id);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Cannot generate keys: " + e.getMessage());
        }
    }

    @GetMapping("/rsa-public-key/{id}")
    public ResponseEntity<String> getPublicKey(@PathVariable int id) {
        RsaKeys keys = storage.getRsaKeys(id);
        if (keys == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(keys.getPublicKey());
    }
}
