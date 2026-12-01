package ua.karazin.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import ua.karazin.crypto.model.AesKey;
import ua.karazin.crypto.model.SessionSetupData;
import ua.karazin.crypto.service.AesService;
import ua.karazin.crypto.service.IAesService;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.crypto.service.RsaService;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Scanner;
import java.util.UUID;

public class ClientApp {

    private static final String SERVER_URL = "http://localhost:8080/api/secure-channel";

    public static void main(String[] args) {
        IRsaService rsaService = new RsaService();
        IAesService aesService = new AesService();
        HttpClient httpClient = HttpClient.newHttpClient();
        ObjectMapper mapper = new ObjectMapper();
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== Secure Channel Client ===");

        while (true) {
            System.out.print("\nEnter message (or 'exit' to quit): ");
            String userMessage = scanner.nextLine();
            if ("exit".equalsIgnoreCase(userMessage.trim())) {
                break;
            }

            try {
                // 1. get public key from server
                HttpRequest keyReq = HttpRequest.newBuilder()
                        .uri(URI.create(SERVER_URL + "/public-key"))
                        .GET()
                        .build();
                HttpResponse<String> keyResp = httpClient.send(keyReq, HttpResponse.BodyHandlers.ofString());
                String rsaId = keyResp.headers().firstValue("x-rsa-id")
                        .orElseThrow(() -> new RuntimeException("No x-rsa-id header"));
                String publicKey = keyResp.body();

                // 2. make aes key and iv
                AesKey aesKey = aesService.generateSecretKey();

                // 3. make session id
                String sessionId = UUID.randomUUID().toString();

                // 4. encrypt session info with public rsa key and send
                SessionSetupData setupData = new SessionSetupData(sessionId, aesKey.getKey(), aesKey.getIv());
                String setupJson = mapper.writeValueAsString(setupData);
                String encryptedSetup = rsaService.encrypt(publicKey, setupJson);

                HttpRequest sessionReq = HttpRequest.newBuilder()
                        .uri(URI.create(SERVER_URL + "/session"))
                        .header("Content-Type", "text/plain")
                        .header("x-rsa-id", rsaId)
                        .POST(HttpRequest.BodyPublishers.ofString(encryptedSetup))
                        .build();
                HttpResponse<String> sessionResp = httpClient.send(sessionReq, HttpResponse.BodyHandlers.ofString());
                if (sessionResp.statusCode() != 200) {
                    System.out.println("Failed to establish session: " + sessionResp.body());
                    continue;
                }

                // 5. encrypt user message with aes and send
                String encryptedMsg = aesService.encrypt(aesKey, userMessage);
                HttpRequest msgReq = HttpRequest.newBuilder()
                        .uri(URI.create(SERVER_URL + "/message"))
                        .header("Content-Type", "text/plain")
                        .header("x-session-id", sessionId)
                        .POST(HttpRequest.BodyPublishers.ofString(encryptedMsg))
                        .build();
                HttpResponse<String> msgResp = httpClient.send(msgReq, HttpResponse.BodyHandlers.ofString());
                if (msgResp.statusCode() != 200) {
                    System.out.println("Server error: " + msgResp.body());
                    continue;
                }

                // 6. decrypt answer and print
                String decryptedReply = aesService.decrypt(aesKey, msgResp.body());
                System.out.println("Session ID: " + sessionId + " (RSA Key ID: " + rsaId + ")");
                System.out.println("Server reply: " + decryptedReply);

            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }
    }
}
