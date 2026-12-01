package ua.karazin.crypto.model;

import com.fasterxml.jackson.annotation.JsonProperty;

public class SessionSummary {
    private String sessionId;

    @JsonProperty("isValid")
    private boolean valid;

    private String expiredAt;

    public SessionSummary() {
    }

    public SessionSummary(String sessionId, boolean valid, String expiredAt) {
        this.sessionId = sessionId;
        this.valid = valid;
        this.expiredAt = expiredAt;
    }

    public String getSessionId() {
        return sessionId;
    }

    public void setSessionId(String sessionId) {
        this.sessionId = sessionId;
    }

    @JsonProperty("isValid")
    public boolean isValid() {
        return valid;
    }

    @JsonProperty("isValid")
    public void setValid(boolean valid) {
        this.valid = valid;
    }

    public String getExpiredAt() {
        return expiredAt;
    }

    public void setExpiredAt(String expiredAt) {
        this.expiredAt = expiredAt;
    }
}
