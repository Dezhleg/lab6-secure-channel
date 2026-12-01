package ua.karazin.crypto.model;

public class EncryptedMessageRequest {
    private String encryptedMessage;
    private String payloadHash;
    private String digitalSignature;

    public EncryptedMessageRequest() {
    }

    public EncryptedMessageRequest(String encryptedMessage, String payloadHash, String digitalSignature) {
        this.encryptedMessage = encryptedMessage;
        this.payloadHash = payloadHash;
        this.digitalSignature = digitalSignature;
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
}
