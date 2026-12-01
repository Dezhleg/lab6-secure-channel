package ua.karazin.crypto.model;

public class EncryptedMessageResponse {
    private String encryptedMessage;
    private String payloadHash;
    private String digitalSignature;
    private String serverTimestampUtc;

    public EncryptedMessageResponse() {
    }

    public EncryptedMessageResponse(String encryptedMessage, String payloadHash, String digitalSignature, String serverTimestampUtc) {
        this.encryptedMessage = encryptedMessage;
        this.payloadHash = payloadHash;
        this.digitalSignature = digitalSignature;
        this.serverTimestampUtc = serverTimestampUtc;
    }

    public String getEncryptedMessage() {
        return encryptedMessage;
    }

    public void setEncryptedMessage(String encryptedMessage) {
        this.encryptedMessage = encryptedMessage;
    }

    public String getPayloadHash() {
        return payloadHash;
    }

    public void setPayloadHash(String payloadHash) {
        this.payloadHash = payloadHash;
    }

    public String getDigitalSignature() {
        return digitalSignature;
    }

    public void setDigitalSignature(String digitalSignature) {
        this.digitalSignature = digitalSignature;
    }

    public String getServerTimestampUtc() {
        return serverTimestampUtc;
    }

    public void setServerTimestampUtc(String serverTimestampUtc) {
        this.serverTimestampUtc = serverTimestampUtc;
    }
}
