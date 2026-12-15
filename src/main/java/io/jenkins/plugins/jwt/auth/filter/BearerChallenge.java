package io.jenkins.plugins.jwt.auth.filter;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

final class BearerChallenge {
    private BearerChallenge() {}

    static void reject(HttpServletResponse response, ProtectedResourceMetadata resource, String reason)
            throws IOException {
        boolean missing = "missing_token".equals(reason);
        boolean insufficient = "insufficient_scope".equals(reason);
        String error = missing ? "unauthorized" : insufficient ? "insufficient_scope" : "invalid_token";
        String challenge = "Bearer";
        if (resource != null) {
            String url = JwtBearerTokenFilterConfiguration.getInstance().getProtectedResourceMetadataUrl(resource);
            if (url != null && url.chars().noneMatch(c -> Character.isISOControl(c) || c == '"' || c == '\\')) {
                challenge += " resource_metadata=\"" + url + "\"";
            }
        }
        if (!missing) {
            challenge += (challenge.equals("Bearer") ? " " : ", ") + "error=\"" + error + "\"";
        }
        response.setHeader("WWW-Authenticate", challenge);
        response.setHeader("Cache-Control", "no-store");
        response.setStatus(insufficient ? HttpServletResponse.SC_FORBIDDEN : HttpServletResponse.SC_UNAUTHORIZED);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType("application/json");
        String description = missing
                ? "Authentication required"
                : insufficient ? "Insufficient scope" : "The access token is expired or invalid";
        response.getWriter().write("{\"error\":\"" + error + "\",\"error_description\":\"" + description + "\"}");
    }
}
