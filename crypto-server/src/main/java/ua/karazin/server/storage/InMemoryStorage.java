package ua.karazin.server.storage;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.model.SessionSummary;
import ua.karazin.crypto.service.IRsaService;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class InMemoryStorage {

    private final IRsaService rsaService;
    private final Map<Integer, RsaKeys> rsaStore = new ConcurrentHashMap<>();
    private final Map<String, SessionInfo> sessionStore = new ConcurrentHashMap<>();
    private final AtomicInteger idCounter = new AtomicInteger(1);
    private final Random random = new Random();

    @Value("${session.expiration-minutes:1}")
    private long sessionExpirationMinutes;

    public InMemoryStorage(IRsaService rsaService) {
        this.rsaService = rsaService;
    }

    @PostConstruct
    public void initKeys() {
        for (int i = 0; i < 10; i++) {
            saveRsaKeys(rsaService.generateCryptoKeys());
        }
        System.out.println("[Server] Generated 10 RSA key pairs in memory. Session TTL = " + sessionExpirationMinutes + " min (UTC).");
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

    public SessionInfo saveSession(String sessionId, AesKey aesKey, String clientPublicKey, int serverRsaId) {
        Instant expiredAtUtc = Instant.now().plus(sessionExpirationMinutes, ChronoUnit.MINUTES);
        SessionInfo info = new SessionInfo(sessionId, aesKey, clientPublicKey, serverRsaId, expiredAtUtc);
        sessionStore.put(sessionId, info);
        return info;
    }

    public SessionInfo getSessionInfo(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        return sessionStore.get(sessionId);
    }

    public List<SessionSummary> getAllSessions() {
        Instant nowUtc = Instant.now();
        List<SessionSummary> result = new ArrayList<>();
        for (SessionInfo info : sessionStore.values()) {
            if (nowUtc.isAfter(info.getExpiredAt())) {
                info.setValid(false);
            }
            result.add(new SessionSummary(
                    info.getSessionId(),
                    info.isValid(),
                    info.getExpiredAt().toString()
            ));
        }
        result.sort(Comparator.comparing(SessionSummary::getExpiredAt));
        return result;
    }
}
