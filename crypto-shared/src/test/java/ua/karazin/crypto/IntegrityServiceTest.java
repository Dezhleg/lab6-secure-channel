package ua.karazin.crypto;

import org.junit.jupiter.api.Test;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.service.IIntegrityService;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.crypto.service.IntegrityService;
import ua.karazin.crypto.service.RsaService;

import static org.junit.jupiter.api.Assertions.*;

class IntegrityServiceTest {

    private final IIntegrityService integrityService = new IntegrityService();
    private final IRsaService rsaService = new RsaService();

    @Test
    void testSha256HashAndTamperDetection() {
        String message = "Перевірка цілісності даних SHA-256";
        String hash = integrityService.computeSha256(message);

        assertEquals(64, hash.length());
        assertTrue(integrityService.verifySha256(message, hash));
        assertFalse(integrityService.verifySha256(message + "!", hash));
    }

    @Test
    void testDigitalSignatureSignAndVerify() {
        RsaKeys keys = rsaService.generateCryptoKeys();
        RsaKeys otherKeys = rsaService.generateCryptoKeys();

        String message = "Signed payload for Lab 7";
        String signature = integrityService.sign(keys.getPrivateKey(), message);

        assertTrue(integrityService.verifySignature(keys.getPublicKey(), message, signature));
        assertFalse(integrityService.verifySignature(keys.getPublicKey(), "Tampered payload", signature));
        assertFalse(integrityService.verifySignature(otherKeys.getPublicKey(), message, signature));
    }
}
