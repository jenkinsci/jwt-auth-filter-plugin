package io.jenkins.plugins.jwt.auth.filter;

import hudson.Extension;
import hudson.ExtensionList;
import hudson.security.csrf.CrumbExclusion;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Exempts POSTs authenticated by JWT or destined for a Bearer challenge from crumb validation.
 *
 * <p>Pinned to a higher-than-default ordinal so it runs before other {@link CrumbExclusion}s that may
 * consume the request themselves (notably the mcp-server {@code Endpoint}). Otherwise a competing
 * exclusion could handle a request carrying an invalid/expired Bearer token as anonymous, bypassing
 * the RFC 6750 401 challenge issued by {@link ProtectedResourceChallengeFilter}.
 */
@Extension(ordinal = 100)
public class JwtBearerTokenCrumbExclusion extends CrumbExclusion {

    /**
     * Logger
     */
    private static final Logger LOG = LoggerFactory.getLogger(JwtBearerTokenCrumbExclusion.class);

    @Override
    public boolean process(HttpServletRequest httpRequest, HttpServletResponse httpResponse, FilterChain chain)
            throws IOException, ServletException {

        // Skip if not on configured path
        String requestURI = httpRequest.getRequestURI();
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        if (!config.anyMatch(requestURI)) {
            LOG.trace(
                    "Request URI '{}' does not match any protected paths - skipping JWT Bearer Crumb filter",
                    requestURI);
            return false;
        }

        String token = JwtBearerTokenFilter.bearerToken(httpRequest);
        boolean metadata = config.isProtectedResource(requestURI, httpRequest.getContextPath());
        if (token == null) {
            if (!metadata || ProtectedResourceChallengeFilter.alreadyAuthenticated()) {
                return false;
            }
        } else if (!metadata) {
            var validation =
                    ExtensionList.lookupSingleton(JwtBearerTokenFilter.class).validate(httpRequest, config, token);
            if (validation.authentication() == null && !validation.strict()) {
                // The JWT filter will fall back to Jenkins authentication, possibly an existing session.
                return false;
            }
        }

        chain.doFilter(httpRequest, httpResponse);
        return true;
    }
}
