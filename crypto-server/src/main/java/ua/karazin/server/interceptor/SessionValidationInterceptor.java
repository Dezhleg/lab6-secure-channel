package ua.karazin.server.interceptor;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import ua.karazin.server.storage.InMemoryStorage;
import ua.karazin.server.storage.SessionInfo;

import java.time.Instant;

@Component
public class SessionValidationInterceptor implements HandlerInterceptor {

    private final InMemoryStorage storage;

    public SessionValidationInterceptor(InMemoryStorage storage) {
        this.storage = storage;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }

        String sessionId = request.getHeader("x-session-id");
        SessionInfo session = storage.getSessionInfo(sessionId);

        if (session == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Session not found");
            return false;
        }

        Instant nowUtc = Instant.now();
        if (!session.isValid() || nowUtc.isAfter(session.getExpiredAt())) {
            session.setValid(false);
            System.out.println("[Server] ActionFilter: Session " + sessionId + " expired at " + session.getExpiredAt() + " (UTC). Returning 440.");
            response.setStatus(440); // 440 Login Time-out
            response.getWriter().write("Session expired");
            return false;
        }

        return true;
    }
}
