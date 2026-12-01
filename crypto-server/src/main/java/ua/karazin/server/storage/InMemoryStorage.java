package ua.karazin.server.storage;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.service.IRsaService;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class InMemoryStorage {

    private final IRsaService rsaService;
    private final Map<Integer, RsaKeys> rsaStore = new ConcurrentHashMap<>();
    private final Map<String, AesKey> sessionStore = new ConcurrentHashMap<>();
    private final AtomicInteger idCounter = new AtomicInteger(1);
    private final Random random = new Random();

    public InMemoryStorage(IRsaService rsaService) {
        this.rsaService = rsaService;
    }

    @PostConstruct
    public void initKeys() {
        // make 10 rsa key pairs on start
        for (int i = 0; i < 10; i++) {
            saveRsaKeys(rsaService.generateCryptoKeys());
        }
        System.out.println("[Server] Generated 10 RSA key pairs in memory.");
    }

    public int saveRsaKeys(RsaKeys keys) {
        int id = idCounter.getAndIncrement();
        rsaStore.put(id, keys);
        return id;
    }

    public RsaKeys getRsaKeys(int id) {
        return rsaStore.get(id);
    }

    public Map.Entry<Integer, RsaKeys> getRandomRsaKey() {
        List<Map.Entry<Integer, RsaKeys>> entries = new ArrayList<>(rsaStore.entrySet());
        if (entries.isEmpty()) {
            int id = saveRsaKeys(rsaService.generateCryptoKeys());
            return Map.entry(id, rsaStore.get(id));
        }
        return entries.get(random.nextInt(entries.size()));
    }

    public void saveSession(String sessionId, AesKey aesKey) {
        sessionStore.put(sessionId, aesKey);
    }

    public AesKey getSession(String sessionId) {
        return sessionStore.get(sessionId);
    }
}
