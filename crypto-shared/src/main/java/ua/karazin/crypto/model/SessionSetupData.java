package ua.karazin.crypto.model;

public class SessionSetupData {
    private String sessionId;
    private String key;
    private String iv;

    public SessionSetupData() {
    }

    public SessionSetupData(String sessionId, String key, String iv) {
        this.sessionId = sessionId;
        this.key = key;
        this.iv = iv;
    }

    public String getSessionId() {
        return sessionId;
    }

    public void setSessionId(String sessionId) {
        this.sessionId = sessionId;
    }

    public String getKey() {
        return key;
    }

    public void setKey(String key) {
        this.key = key;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }
}
