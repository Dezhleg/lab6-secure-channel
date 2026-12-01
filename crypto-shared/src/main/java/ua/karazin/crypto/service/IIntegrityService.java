package ua.karazin.crypto.service;

public interface IIntegrityService {
    String computeSha256(String data);
    boolean verifySha256(String data, String expectedHash);
    String sign(String privateKeyBase64, String data);
    boolean verifySignature(String publicKeyBase64, String data, String signatureBase64);
}
