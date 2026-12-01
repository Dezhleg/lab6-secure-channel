package ua.karazin.crypto.service;

import ua.karazin.crypto.model.RsaKeys;

public interface IRsaService {
    RsaKeys generateCryptoKeys();
    String encrypt(String publicKey, String plainText);
    String decrypt(String privateKey, String cipherText);
}
