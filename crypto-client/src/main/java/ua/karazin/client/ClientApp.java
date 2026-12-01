package ua.karazin.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.model.EncryptedMessageRequest;
import ua.karazin.crypto.model.EncryptedMessageResponse;
import ua.karazin.crypto.model.RsaKeys;
import ua.karazin.crypto.model.SessionHandshakeRequest;
import ua.karazin.crypto.model.SessionSetupData;
import ua.karazin.crypto.service.AesService;
import ua.karazin.crypto.service.IAesService;
import ua.karazin.crypto.service.IIntegrityService;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.crypto.service.IntegrityService;
import ua.karazin.crypto.service.RsaService;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Scanner;
import java.util.UUID;

public class ClientApp {

    private static final String SERVER_URL = "http://localhost:8080/api/secure-channel";

    private static class ClientSessionState {
        String sessionId;
        AesKey aesKey;
        String rsaId;
        String serverPublicKey;
    }

    public static void main(String[] args) {
        IRsaService rsaService = new RsaService();
        IAesService aesService = new AesService();
        IIntegrityService integrityService = new IntegrityService();
        HttpClient httpClient = HttpClient.newHttpClient();
        ObjectMapper mapper = new ObjectMapper();
        Scanner scanner = new Scanner(System.in);

        // Generate client RSA keypair for digital signatures
        RsaKeys clientRsaKeys = rsaService.generateCryptoKeys();
        ClientSessionState activeSession = null;

        System.out.println("=== Secure Channel Client (Lab 7: Session TTL + Digital Signature + UTC->Local) ===");
        System.out.println("Commands: type message, 'tamper <text>' to test signature check, or 'exit' to quit.");

        while (true) {
            System.out.print("Enter message (or 'exit' to quit): ");
            String rawInput = scanner.nextLine();
            if ("exit".equalsIgnoreCase(rawInput.trim())) {
                break;
            }
            if (rawInput.trim().isEmpty()) {
                continue;
            }

            boolean simulateTamper = false;
            String userMessage = rawInput;
            if (rawInput.startsWith("tamper ")) {
                simulateTamper = true;
                userMessage = rawInput.substring("tamper ".length());
            }

            try {
                if (activeSession == null) {
                    activeSession = establishSession(httpClient, mapper, rsaService, aesService, clientRsaKeys.getPublicKey());
                }

                HttpResponse<String> msgResp = sendSignedEncryptedMessage(
                        httpClient, mapper, aesService, integrityService,
                        activeSession, clientRsaKeys.getPrivateKey(), userMessage, simulateTamper
                );

                // Handle HTTP 440 (Session expired) -> create new session and resend
                if (msgResp.statusCode() == 440) {
                    System.out.println("[Client] Server returned HTTP 440 (Session Expired). Creating a new session...");
                    activeSession = establishSession(httpClient, mapper, rsaService, aesService, clientRsaKeys.getPublicKey());
                    msgResp = sendSignedEncryptedMessage(
                            httpClient, mapper, aesService, integrityService,
                            activeSession, clientRsaKeys.getPrivateKey(), userMessage, simulateTamper
                    );
                }

                if (msgResp.statusCode() != 200) {
                    System.out.println("[Client] Server rejected request (HTTP " + msgResp.statusCode() + "): " + msgResp.body());
                    continue;
                }

                EncryptedMessageResponse replyDto = mapper.readValue(msgResp.body(), EncryptedMessageResponse.class);
                String decryptedReply = aesService.decrypt(activeSession.aesKey, replyDto.getEncryptedMessage());

                // Verify server's SHA-256 hash & RSA digital signature
                boolean replyHashOk = integrityService.verifySha256(decryptedReply, replyDto.getPayloadHash());
                boolean replySigOk = integrityService.verifySignature(
                        activeSession.serverPublicKey,
                        decryptedReply,
                        replyDto.getDigitalSignature()
                );

                // Convert server UTC timestamp to client local timezone
                Instant utcInstant = Instant.parse(replyDto.getServerTimestampUtc());
                ZonedDateTime localDateTime = ZonedDateTime.ofInstant(utcInstant, ZoneId.systemDefault());
                String formattedLocalTime = localDateTime.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z"));

                System.out.println("Session ID: " + activeSession.sessionId + " (RSA Key ID: " + activeSession.rsaId + ")");
                System.out.println("Server Integrity Check: " + (replyHashOk && replySigOk ? "VALID (SHA-256 + RSA Signature)" : "FAILED"));
                System.out.println("Server Time (UTC):   " + replyDto.getServerTimestampUtc());
                System.out.println("Client Time (Local): " + formattedLocalTime);
                System.out.println("Server reply: " + decryptedReply);

            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }
    }

    private static ClientSessionState establishSession(
            HttpClient httpClient,
            ObjectMapper mapper,
            IRsaService rsaService,
            IAesService aesService,
            String clientPublicKey) throws Exception {

        HttpRequest keyReq = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/public-key"))
                .GET()
                .build();
        HttpResponse<String> keyResp = httpClient.send(keyReq, HttpResponse.BodyHandlers.ofString());
        String rsaId = keyResp.headers().firstValue("x-rsa-id")
                .orElseThrow(() -> new RuntimeException("No x-rsa-id header"));
        String serverPublicKey = keyResp.body();

        AesKey aesKey = aesService.generateSecretKey();
        String sessionId = UUID.randomUUID().toString();

        SessionSetupData setupData = new SessionSetupData(sessionId, aesKey.getKey(), aesKey.getIv());
        String setupJson = mapper.writeValueAsString(setupData);
        String encryptedSetup = rsaService.encrypt(serverPublicKey, setupJson);

        SessionHandshakeRequest handshake = new SessionHandshakeRequest(encryptedSetup, clientPublicKey);
        String handshakeJson = mapper.writeValueAsString(handshake);

        HttpRequest sessionReq = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/session"))
                .header("Content-Type", "application/json")
                .header("x-rsa-id", rsaId)
                .POST(HttpRequest.BodyPublishers.ofString(handshakeJson))
                .build();
        HttpResponse<String> sessionResp = httpClient.send(sessionReq, HttpResponse.BodyHandlers.ofString());
        if (sessionResp.statusCode() != 200) {
            throw new RuntimeException("Failed to establish session: " + sessionResp.body());
        }

        ClientSessionState state = new ClientSessionState();
        state.sessionId = sessionId;
        state.aesKey = aesKey;
        state.rsaId = rsaId;
        state.serverPublicKey = serverPublicKey;
        System.out.println("[Client] Established new session: " + sessionId + " (RSA Key ID: " + rsaId + ")");
        return state;
    }

    private static HttpResponse<String> sendSignedEncryptedMessage(
            HttpClient httpClient,
            ObjectMapper mapper,
            IAesService aesService,
            IIntegrityService integrityService,
            ClientSessionState session,
            String clientPrivateKey,
            String plainMessage,
            boolean simulateTamper) throws Exception {

        String hash = integrityService.computeSha256(plainMessage);
        String signature = integrityService.sign(clientPrivateKey, plainMessage);
        if (simulateTamper) {
            hash = "0000" + hash.substring(4);
            System.out.println("[Client] Simulating tampered hash/signature...");
        } else {
            System.out.println("[Client] Computed SHA-256: " + hash.substring(0, 16) + "... & RSA Digital Signature");
        }

        String encryptedMsg = aesService.encrypt(session.aesKey, plainMessage);
        EncryptedMessageRequest payload = new EncryptedMessageRequest(encryptedMsg, hash, signature);
        String payloadJson = mapper.writeValueAsString(payload);

        HttpRequest msgReq = HttpRequest.newBuilder()
                .uri(URI.create(SERVER_URL + "/message"))
                .header("Content-Type", "application/json")
                .header("x-session-id", session.sessionId)
                .POST(HttpRequest.BodyPublishers.ofString(payloadJson))
                .build();

        return httpClient.send(msgReq, HttpResponse.BodyHandlers.ofString());
    }
}
