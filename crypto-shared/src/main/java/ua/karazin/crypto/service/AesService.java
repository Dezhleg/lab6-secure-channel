package ua.karazin.crypto.service;

import ua.karazin.crypto.model.AesKey;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

public class AesService implements IAesService {

    @Override
    public AesKey generateSecretKey() {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES");
            keyGen.init(256);
            SecretKey secretKey = keyGen.generateKey();

            byte[] ivBytes = new byte[16];
            new SecureRandom().nextBytes(ivBytes);

            String keyBase64 = Base64.getEncoder().encodeToString(secretKey.getEncoded());
            String ivBase64 = Base64.getEncoder().encodeToString(ivBytes);
            return new AesKey(keyBase64, ivBase64);
        } catch (Exception e) {
            throw new RuntimeException("AES key generation failed", e);
        }
    }

    @Override
    public String encrypt(AesKey aesKey, String plainText) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(aesKey.getKey());
            byte[] ivBytes = Base64.getDecoder().decode(aesKey.getIv());

            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
            IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

            byte[] encrypted = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(encrypted);
        } catch (Exception e) {
            throw new RuntimeException("AES encrypt failed", e);
        }
    }

    @Override
    public String decrypt(AesKey aesKey, String cipherText) {
        try {
            byte[] keyBytes = Base64.getDecoder().decode(aesKey.getKey());
            byte[] ivBytes = Base64.getDecoder().decode(aesKey.getIv());

            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
            IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);

            byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(cipherText));
            return new String(decrypted, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("AES decrypt failed", e);
        }
    }
}
