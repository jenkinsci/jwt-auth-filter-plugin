package io.jenkins.plugins.jwt.auth.filter;

import hudson.Extension;
import hudson.security.csrf.CrumbExclusion;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

/** Handle bearer POSTs before consuming exclusions. Never grant a crumb exemption on a partial result. */
@Extension(ordinal = 100)
public class JwtBearerTokenCrumbExclusion extends CrumbExclusion {
    @Override
    public boolean process(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        return JwtBearerTokenFilter.process(request, response, chain);
    }
}
