package ua.karazin.crypto.model;

public class SessionHandshakeRequest {
    private String encryptedSessionData;
    private String clientPublicKey;

    public SessionHandshakeRequest() {
    }

    public SessionHandshakeRequest(String encryptedSessionData, String clientPublicKey) {
        this.encryptedSessionData = encryptedSessionData;
        this.clientPublicKey = clientPublicKey;
    }

    public String getEncryptedSessionData() {
        return encryptedSessionData;
    }

    public void setEncryptedSessionData(String encryptedSessionData) {
        this.encryptedSessionData = encryptedSessionData;
    }

    public String getClientPublicKey() {
        return clientPublicKey;
    }

    public void setClientPublicKey(String clientPublicKey) {
        this.clientPublicKey = clientPublicKey;
    }
}
