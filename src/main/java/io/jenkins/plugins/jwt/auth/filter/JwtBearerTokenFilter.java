package io.jenkins.plugins.jwt.auth.filter;

import hudson.init.InitMilestone;
import hudson.init.Initializer;
import hudson.init.Terminator;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.util.PluginServletFilter;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import jenkins.model.Jenkins;
import jenkins.security.SecurityListener;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.userdetails.User;

/** Authentication is scoped to the downstream filter chain, never written into a browser session. */
public final class JwtBearerTokenFilter implements Filter {
    private static final Logger LOG = LoggerFactory.getLogger(JwtBearerTokenFilter.class);
    private static final JwtBearerTokenFilter INSTANCE = new JwtBearerTokenFilter();
    private static final String ACTIVE = JwtBearerTokenFilter.class.getName() + ".active";
    private static final String SCHEME = "Bearer";
    private static final int MAX_TOKEN_LENGTH = 16384;

    private record ActiveRequest(JwtBearerTokenAuthentication authentication, String method, String path) {
        boolean matches(HttpServletRequest request) {
            return authentication == Jenkins.getAuthentication2()
                    && method.equals(request.getMethod())
                    && path.equals(request.getRequestURI());
        }
    }

    @Initializer(after = InitMilestone.PLUGINS_STARTED)
    public static void register() throws ServletException {
        PluginServletFilter.addFilter(INSTANCE);
    }

    @Terminator
    public static void unregister() throws ServletException {
        PluginServletFilter.removeFilter(INSTANCE);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        // The crumb exclusion already wrapped this POST in its verified, request-local ACL context.
        if (request instanceof HttpServletRequest req
                && response instanceof HttpServletResponse rsp
                && !(req.getAttribute(ACTIVE) instanceof ActiveRequest active && active.matches(req))
                && process(req, rsp, chain)) {
            return;
        }
        chain.doFilter(request, response);
    }

    /** Returns false only when normal Jenkins handling (including CSRF validation) should continue. */
    static boolean process(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        String path = request.getRequestURI();
        List<Issuer> policies =
                config.getIssuers().stream().filter(i -> i.matchesPath(path)).toList();
        ProtectedResourceMetadata resource = config.findProtectedResource(path, request.getContextPath());
        if (policies.isEmpty() && resource == null) {
            return false;
        }

        var headers = request.getHeaders("Authorization");
        List<String> values = headers == null ? List.of() : Collections.list(headers);
        String bearer = values.stream()
                .filter(JwtBearerTokenFilter::isBearer)
                .findFirst()
                .orElse(null);
        var current = Jenkins.getAuthentication2();
        if (bearer == null
                && policies.stream().noneMatch(Issuer::isRequireBearer)
                && (resource == null || (current.isAuthenticated() && !ACL.isAnonymous2(current)))) {
            return false;
        }

        String requestId = UUID.randomUUID().toString();
        response.setHeader("X-Jenkins-JWT-Request-Id", requestId);
        JwtAuthenticator.Decision decision;
        if (bearer == null) {
            decision = JwtAuthenticator.Decision.denied("missing_token");
        } else if (values.size() != 1 || bearer.length() > MAX_TOKEN_LENGTH + SCHEME.length() + 1) {
            decision = JwtAuthenticator.Decision.denied("invalid_header");
        } else {
            String token = bearer.substring(SCHEME.length()).strip();
            decision = JwtAuthenticator.authenticate(token, request.getMethod(), policies);
        }
        JwtBearerTokenAuthentication auth = decision.authentication();
        if (auth == null) {
            if ("account_rejected".equals(decision.reason())) {
                SecurityListener.fireFailedToAuthenticate(decision.identity().username());
            }
            BearerChallenge.reject(response, resource, decision.reason());
            audit(request, requestId, decision, response.getStatus(), decision.reason());
            return true;
        }

        boolean completed = false;
        try (ACLContext context = ACL.as2(auth)) {
            request.setAttribute(ACTIVE, new ActiveRequest(auth, request.getMethod(), path));
            SecurityListener.fireAuthenticated2(new User(auth.getName(), "", auth.getAuthorities()));
            chain.doFilter(request, response);
            completed = true;
        } finally {
            request.removeAttribute(ACTIVE);
            int status = completed ? response.getStatus() : 0;
            audit(request, requestId, decision, status, completed ? "completed" : "error");
        }
        return true;
    }

    private static boolean isBearer(String header) {
        int length = SCHEME.length();
        return header.regionMatches(true, 0, SCHEME, 0, length)
                && (header.length() == length || Character.isWhitespace(header.charAt(length)));
    }

    private static void audit(
            HttpServletRequest request,
            String requestId,
            JwtAuthenticator.Decision decision,
            int status,
            String result) {
        JwtAuthenticator.Identity identity = decision.identity();
        LOG.info(
                "jwt request={} method={} path={} issuer={} client={} actor={} user={} result={} status={}",
                requestId,
                safe(request.getMethod()),
                safe(request.getRequestURI()),
                identity == null ? "-" : safe(identity.issuer()),
                identity == null ? "-" : safe(identity.client()),
                identity == null ? "-" : safe(identity.actor()),
                identity == null ? "-" : safe(identity.username()),
                result,
                status);
    }

    private static String safe(String value) {
        if (value == null) {
            return "-";
        }
        return value.substring(0, Math.min(512, value.length())).replaceAll("[\\p{C}\\p{Z}=]", "_");
    }
}
