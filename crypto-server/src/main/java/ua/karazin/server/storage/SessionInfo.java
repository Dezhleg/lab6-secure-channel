package ua.karazin.server.storage;

import ua.karazin.crypto.model.AesKey;

import java.time.Instant;

public class SessionInfo {
    private final String sessionId;
    private final AesKey aesKey;
    private final String clientPublicKey;
    private final int serverRsaId;
    private final Instant expiredAt;
    private volatile boolean valid;

    public SessionInfo(String sessionId, AesKey aesKey, String clientPublicKey, int serverRsaId, Instant expiredAt) {
        this.sessionId = sessionId;
        this.aesKey = aesKey;
        this.clientPublicKey = clientPublicKey;
        this.serverRsaId = serverRsaId;
        this.expiredAt = expiredAt;
        this.valid = true;
    }

    public String getSessionId() {
        return sessionId;
    }

    public AesKey getAesKey() {
        return aesKey;
    }

    public String getClientPublicKey() {
        return clientPublicKey;
    }

    public int getServerRsaId() {
        return serverRsaId;
    }

    public Instant getExpiredAt() {
        return expiredAt;
    }

    public boolean isValid() {
        return valid;
    }

    public void setValid(boolean valid) {
        this.valid = valid;
    }
}
