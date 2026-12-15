package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import hudson.model.User;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.security.csrf.CrumbExclusion;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import jenkins.model.Jenkins;
import jenkins.security.SecurityListener;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;

/** The crumb decision and the servlet filter must use the same verified identity exactly once. */
@WithJenkins
class JwtBearerTokenCrumbExclusionTest {

    @Test
    void invalidBearerTokenIsChallengedAndNotConsumedByCompetingCrumbExclusion(JenkinsRule jenkinsRule)
            throws Exception {
        configure(jenkinsRule);

        // A structurally invalid token: rejected without any JWKS network access.
        HttpResponse<String> response = post(jenkinsRule.getURL() + "mcp-test/mcp", "not-a-valid-jwt");

        assertEquals(
                401,
                response.statusCode(),
                "An invalid Bearer token on a protected resource must be challenged with 401, "
                        + "not consumed by a competing CrumbExclusion. Body was: " + response.body());
        assertTrue(
                response.body().contains("invalid_token"),
                "Challenge body should signal invalid_token; body was: " + response.body());
        assertFalse(
                response.body().contains(ConsumingCrumbExclusion.MARKER),
                "The competing CrumbExclusion must not have handled the request; body was: " + response.body());
    }

    @Test
    void missingBearerTokenOnProtectedResourceIsChallengedBeforeCompetingCrumbExclusion(JenkinsRule jenkinsRule)
            throws Exception {
        configure(jenkinsRule);

        HttpResponse<String> response = post(jenkinsRule.getURL() + "mcp-test/mcp", null);

        assertEquals(
                401,
                response.statusCode(),
                "A protected resource without a bearer token must be challenged, "
                        + "not consumed by a competing CrumbExclusion.");
        assertTrue(response.body().contains("\"error\":\"unauthorized\""), response.body());
        assertFalse(response.body().contains(ConsumingCrumbExclusion.MARKER), response.body());
        assertTrue(
                response.headers().firstValue("WWW-Authenticate").orElse("").contains("oauth-protected-resource"),
                "Challenge should advertise protected-resource metadata.");
    }

    /**
     * Regression test for the double build trigger bug.
     *
     * <p>When a UI POST (e.g. a build request) reaches a protected path without a Bearer token,
     * {@link JwtBearerTokenCrumbExclusion#process} must return {@code false} <em>without</em> driving
     * the filter chain, so Jenkins core {@code CrumbFilter} performs normal CSRF crumb validation and
     * processes the request exactly once. The previous code called {@code chain.doFilter()} on this
     * branch and then returned {@code false}, so the request was processed here and again by
     * {@code CrumbFilter} after crumb validation — triggering the build twice.
     */
    @Test
    void noBearerTokenMustNotDriveChain(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        JwtBearerTokenFilterConfiguration.getInstance().setProtectedResources(List.of());
        String basePath = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        String protectedUri = basePath + "/mcp-test/mcp";

        AtomicInteger chainCalls = new AtomicInteger(0);
        HttpServletRequest request = fakeRequest(protectedUri, null, basePath);
        HttpServletResponse response = fakeResponse();
        FilterChain chain = (req, resp) -> chainCalls.incrementAndGet();

        boolean handled = new JwtBearerTokenCrumbExclusion().process(request, response, chain);

        assertFalse(
                handled,
                "A no-Bearer-token request on a protected path must return false so CrumbFilter runs "
                        + "normal CSRF crumb validation exactly once.");
        assertEquals(
                0,
                chainCalls.get(),
                "A no-Bearer-token request must NOT drive the filter chain here; doing so double-processes "
                        + "the UI request and triggers the build twice.");
    }

    @Test
    void normalSessionStillRequiresCrumbOnMetadataPath(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        String base = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        HttpServletRequest request = fakeRequest(base + "/mcp-test/mcp", null, base);
        var session = UsernamePasswordAuthenticationToken.authenticated("browser", "", List.of());
        try (ACLContext context = ACL.as2(session)) {
            assertFalse(new JwtBearerTokenCrumbExclusion().process(request, fakeResponse(), (req, rsp) -> {
                throw new AssertionError("Jenkins must perform the crumb check");
            }));
        }
    }

    @Test
    void downstreamFailureIsPropagatedOnceAndContextRestored(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        String base = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        RSAKey key = new RSAKeyGenerator(2048).keyID("k1").generate();
        Issuer issuer = signingPolicy(base, key);
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(issuer));
        User.getById("alice", true).save();
        String bearer = "Bearer " + sign(key, "jobs.read");
        HttpServletRequest request = fakeRequest(base + "/mcp-test/mcp", bearer, base);
        var previous = Jenkins.getAuthentication2();
        AtomicInteger calls = new AtomicInteger();
        IOException downstream = new IOException("test failure");
        FilterChain chain = (req, rsp) -> new JwtBearerTokenFilter().doFilter(req, rsp, (inner, response) -> {
            assertEquals("alice", Jenkins.getAuthentication2().getName());
            calls.incrementAndGet();
            throw downstream;
        });
        IOException thrown = assertThrows(
                IOException.class, () -> new JwtBearerTokenCrumbExclusion().process(request, fakeResponse(), chain));
        assertSame(downstream, thrown);
        assertSame(previous, Jenkins.getAuthentication2());
        assertEquals(1, calls.get());
        Events events =
                jenkinsRule.jenkins.getExtensionList(SecurityListener.class).get(Events.class);
        assertEquals(1, events.calls);
    }

    @Test
    void rejectsInsufficientScopeAndAmbiguousPoliciesBeforeDispatch(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        String base = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        RSAKey key = new RSAKeyGenerator(2048).keyID("k1").generate();
        Issuer issuer = signingPolicy(base, key);
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        config.setIssuers(List.of(issuer));
        User.getById("alice", true).save();
        String url = jenkinsRule.getURL() + "mcp-test/mcp";
        HttpResponse<String> denied = post(url, sign(key, "unrelated"));
        assertEquals(403, denied.statusCode());
        assertTrue(denied.body().contains("insufficient_scope"));
        assertTrue(denied.headers().firstValue("X-Jenkins-JWT-Request-Id").isPresent());
        config.setIssuers(List.of(issuer, signingPolicy(base, key)));
        assertEquals(401, post(url, sign(key, "jobs.read")).statusCode());
    }

    @Test
    void invalidBearerOutsideMetadataCannotDispatch(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        JwtBearerTokenFilterConfiguration.getInstance().setProtectedResources(List.of());
        String base = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        HttpServletRequest request = fakeRequest(base + "/mcp-test/mcp", "bearer invalid", base);
        assertTrue(new JwtBearerTokenCrumbExclusion().process(request, fakeResponse(), (req, rsp) -> {
            throw new AssertionError("Invalid credentials must be terminal");
        }));
    }

    @Test
    void bearerOnlyPolicyRejectsExistingSession(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        String base = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        JwtBearerTokenFilterConfiguration.getInstance().getIssuers().get(0).setRequireBearer(true);
        HttpServletRequest request = fakeRequest(base + "/mcp-test/mcp", null, base);
        var session = UsernamePasswordAuthenticationToken.authenticated("browser", "", List.of());
        try (ACLContext context = ACL.as2(session)) {
            assertTrue(new JwtBearerTokenCrumbExclusion().process(request, fakeResponse(), (req, rsp) -> {
                throw new AssertionError("Bearer-only policy must reject session credentials");
            }));
        }
    }

    @Test
    void signingKeyAndClaimsMustBelongToOnePolicy(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule);
        RSAKey first = new RSAKeyGenerator(2048).keyID("k1").generate();
        RSAKey second = new RSAKeyGenerator(2048).keyID("k1").generate();
        Issuer signingIssuer = signingPolicy("", first);
        signingIssuer.setExpectedIssuer("https://other.example.test");
        Issuer claimsIssuer = signingPolicy("", second);
        String token = sign(first, "jobs.read");
        assertEquals(
                "invalid_signature",
                JwtAuthenticator.authenticate(token, "POST", List.of(signingIssuer, claimsIssuer))
                        .reason());
        assertEquals(
                "no_unique_policy",
                JwtAuthenticator.authenticate(token, "GET", List.of(claimsIssuer))
                        .reason());
        claimsIssuer.setSigningAlgorithm("PS256");
        assertEquals(
                "invalid_profile",
                JwtAuthenticator.authenticate(token, "POST", List.of(claimsIssuer))
                        .reason());
    }

    private static Issuer signingPolicy(String base, RSAKey key) {
        Issuer issuer = new TestIssuer(
                "https://issuer.example.test", "jenkins", base + "/mcp-test/**", url -> new JWKSet(key.toPublicJWK()));
        issuer.setAllowedMethods("POST");
        issuer.setUsernameClaim("sub");
        return issuer;
    }

    private static String sign(RSAKey key, String scope) throws Exception {
        Instant now = Instant.now();
        return TestIssuer.sign(
                key,
                new JWTClaimsSet.Builder()
                        .subject("alice")
                        .issuer("https://issuer.example.test")
                        .audience("jenkins")
                        .issueTime(Date.from(now))
                        .expirationTime(Date.from(now.plusSeconds(180)))
                        .claim("scope", scope)
                        .build());
    }

    @TestExtension
    public static class Events extends SecurityListener {
        int calls;

        @Override
        protected void authenticated2(UserDetails details) {
            if ("alice".equals(details.getUsername())) {
                calls++;
            }
        }
    }

    private static HttpServletRequest fakeRequest(String requestURI, String authHeader, String contextPath) {
        Map<String, Object> attributes = new HashMap<>();
        return (HttpServletRequest) Proxy.newProxyInstance(
                JwtBearerTokenCrumbExclusionTest.class.getClassLoader(),
                new Class<?>[] {HttpServletRequest.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getRequestURI" -> requestURI;
                    case "getContextPath" -> contextPath;
                    case "getMethod" -> "POST";
                    case "getAttribute" -> attributes.get(args[0]);
                    case "setAttribute" -> attributes.put((String) args[0], args[1]);
                    case "removeAttribute" -> attributes.remove(args[0]);
                    case "getHeaders" ->
                        authHeader == null
                                ? Collections.emptyEnumeration()
                                : Collections.enumeration(List.of(authHeader));
                    case "getHeader" -> "Authorization".equalsIgnoreCase((String) args[0]) ? authHeader : null;
                    default -> defaultValue(method.getReturnType());
                });
    }

    private static HttpServletResponse fakeResponse() {
        return (HttpServletResponse) Proxy.newProxyInstance(
                JwtBearerTokenCrumbExclusionTest.class.getClassLoader(),
                new Class<?>[] {HttpServletResponse.class},
                (proxy, method, args) -> "getWriter".equals(method.getName())
                        ? new PrintWriter(new StringWriter())
                        : defaultValue(method.getReturnType()));
    }

    private static Object defaultValue(Class<?> returnType) {
        if (returnType == boolean.class) {
            return false;
        }
        if (returnType == int.class) {
            return 0;
        }
        if (returnType == long.class) {
            return 0L;
        }
        return null;
    }

    private void configure(JenkinsRule jenkinsRule) throws Exception {
        String basePath = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        Issuer issuer = new Issuer("https://jwks.example.com/certs", "test-audience", basePath + "/mcp-test/**");

        ProtectedResourceMetadata protectedResource = new ProtectedResourceMetadata("/mcp-test/mcp");
        protectedResource.setAuthorizationServer("https://auth.example.com");
        protectedResource.setScopesSupportedValue("openid,profile");

        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        config.setIssuers(List.of(issuer));
        config.setProtectedResources(List.of(protectedResource));

        jenkinsRule.jenkins.setSecurityRealm(jenkinsRule.createDummySecurityRealm());
        FullControlOnceLoggedInAuthorizationStrategy strategy = new FullControlOnceLoggedInAuthorizationStrategy();
        strategy.setAllowAnonymousRead(false);
        jenkinsRule.jenkins.setAuthorizationStrategy(strategy);
    }

    private HttpResponse<String> post(String url, String bearerToken) throws Exception {
        HttpClient httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"));
        if (bearerToken != null) {
            requestBuilder.header("Authorization", "Bearer " + bearerToken);
        }
        return httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Mimics the mcp-server {@code Endpoint}: a {@link CrumbExclusion} that serves the request itself
     * (returning HTTP 200) instead of forwarding the chain. Its default ordinal (0) is lower than the
     * pinned ordinal of {@link JwtBearerTokenCrumbExclusion}, so it must never get the chance to
     * handle a Bearer-bearing request to the protected endpoint.
     */
    @TestExtension
    public static class ConsumingCrumbExclusion extends CrumbExclusion {

        static final String MARKER = "consumed-as-anonymous";

        @Override
        public boolean process(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            String uri = request.getRequestURI();
            if (uri != null && uri.contains("/mcp-test/")) {
                response.setStatus(HttpServletResponse.SC_OK);
                response.setContentType("application/json;charset=UTF-8");
                response.getWriter().write("{\"status\":\"FAILED\",\"message\":\"" + MARKER + "\"}");
                response.getWriter().flush();
                return true;
            }
            return false;
        }
    }
}
