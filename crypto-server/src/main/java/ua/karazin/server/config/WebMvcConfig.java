package ua.karazin.server.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import ua.karazin.server.interceptor.SessionValidationInterceptor;

@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    private final SessionValidationInterceptor sessionValidationInterceptor;

    public WebMvcConfig(SessionValidationInterceptor sessionValidationInterceptor) {
        this.sessionValidationInterceptor = sessionValidationInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(sessionValidationInterceptor)
                .addPathPatterns("/api/secure-channel/message");
    }
}
