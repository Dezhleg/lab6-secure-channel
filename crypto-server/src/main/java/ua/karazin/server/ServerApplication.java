package ua.karazin.server;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import ua.karazin.crypto.service.AesService;
import ua.karazin.crypto.service.IAesService;
import ua.karazin.crypto.service.IIntegrityService;
import ua.karazin.crypto.service.IRsaService;
import ua.karazin.crypto.service.IntegrityService;
import ua.karazin.crypto.service.RsaService;

@SpringBootApplication
public class ServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(ServerApplication.class, args);
    }

    @Bean
    public IRsaService rsaService() {
        return new RsaService();
    }

    @Bean
    public IAesService aesService() {
        return new AesService();
    }

    @Bean
    public IIntegrityService integrityService() {
        return new IntegrityService();
    }
}
