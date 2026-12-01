package ua.karazin.crypto;

import org.junit.jupiter.api.Test;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.service.AesService;
import ua.karazin.crypto.service.IAesService;

import static org.junit.jupiter.api.Assertions.*;

class AesServiceTest {

    private final IAesService aesService = new AesService();

    @Test
    void testEncryptAndDecrypt() {
        AesKey key = aesService.generateSecretKey();
        assertNotNull(key.getKey());
        assertNotNull(key.getIv());

        String text = "Привіт, це тестове повідомлення для AES!";
        String encrypted = aesService.encrypt(key, text);
        assertNotEquals(text, encrypted);

        String decrypted = aesService.decrypt(key, encrypted);
        assertEquals(text, decrypted);
    }

    @Test
    void testDecryptWithWrongKeyThrows() {
        AesKey key1 = aesService.generateSecretKey();
        AesKey key2 = aesService.generateSecretKey();

        String encrypted = aesService.encrypt(key1, "my message");
        assertThrows(RuntimeException.class, () -> aesService.decrypt(key2, encrypted));
    }
}
