package ua.karazin.crypto.service;

import ua.karazin.crypto.model.AesKey;

public interface IAesService {
    AesKey generateSecretKey();
    String encrypt(AesKey aesKey, String plainText);
    String decrypt(AesKey aesKey, String cipherText);
}
