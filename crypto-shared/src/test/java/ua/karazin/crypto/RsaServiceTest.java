package ua.karazin.crypto;

import org.junit.jupiter.api.Test;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.crypto.service.RsaService;

import static org.junit.jupiter.api.Assertions.*;

class RsaServiceTest {

    private final IRsaService rsaService = new RsaService();

    @Test
    void testEncryptAndDecrypt() {
        RsaKeys keys = rsaService.generateCryptoKeys();
        assertNotNull(keys.getPublicKey());
        assertNotNull(keys.getPrivateKey());

        String text = "Hello server, test RSA 123!";
        String encrypted = rsaService.encrypt(keys.getPublicKey(), text);
        assertNotEquals(text, encrypted);

        String decrypted = rsaService.decrypt(keys.getPrivateKey(), encrypted);
        assertEquals(text, decrypted);
    }

    @Test
    void testDecryptWithWrongKeyThrows() {
        RsaKeys keys1 = rsaService.generateCryptoKeys();
        RsaKeys keys2 = rsaService.generateCryptoKeys();

        String encrypted = rsaService.encrypt(keys1.getPublicKey(), "secret data");
        assertThrows(RuntimeException.class, () -> rsaService.decrypt(keys2.getPrivateKey(), encrypted));
    }
}
