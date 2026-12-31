package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.*;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import hudson.model.Cause;
import hudson.model.Item;
import hudson.model.ParametersDefinitionProperty;
import hudson.model.StringParameterDefinition;
import hudson.model.User;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import jenkins.model.Jenkins;
import jenkins.security.ApiTokenProperty;
import org.htmlunit.HttpMethod;
import org.htmlunit.WebRequest;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class StrictAccessTokenTest {
    private static final String ISSUER = "https://idp.example/realms/test";
    private static final String AUDIENCE = "jenkins-api";

    private JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject("id-alice")
                .audience(AUDIENCE)
                .issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + 300_000))
                .claim("typ", "Bearer")
                .claim("preferred_username", "alice")
                .claim("groups", List.of("users"));
    }

    private String token(RSAKey key, Consumer<JWTClaimsSet.Builder> change) throws Exception {
        var builder = claims();
        change.accept(builder);
        var jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), builder.build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private HttpResponse<String> request(JenkinsRule rule, String path, String authorization, boolean post)
            throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(rule.getURL() + path)).header("Authorization", authorization);
        if (post) builder.POST(HttpRequest.BodyPublishers.noBody());
        return HttpClient.newHttpClient().send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private void serveKeys(HttpServer server, String path, RSAKey key) {
        byte[] jwks = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        server.createContext(path, exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, jwks.length);
            exchange.getResponseBody().write(jwks);
            exchange.close();
        });
    }

    @Test
    void sessionFallbackRequiresCrumbAndStrictModeChallengesMixedCaseBearer(JenkinsRule rule) throws Exception {
        var key = new RSAKeyGenerator(2048).keyID("signing-key").generate();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        serveKeys(server, "/keys", key);
        server.start();
        try {
            var issuer = new Issuer("http://127.0.0.1:" + server.getAddress().getPort() + "/keys", AUDIENCE, "/**");
            issuer.setExpectedIssuer(ISSUER);
            var config = JwtBearerTokenFilterConfiguration.getInstance();
            config.setIssuers(List.of(issuer));
            rule.jenkins.setSecurityRealm(rule.createDummySecurityRealm());
            rule.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                    .grant(Jenkins.ADMINISTER)
                    .everywhere()
                    .to("alice", "bob"));
            var job = rule.createFreeStyleProject("probe");
            var client = rule.createWebClient().login("bob");
            var who = new WebRequest(
                    rule.getURL().toURI().resolve("whoAmI/api/json").toURL());
            var build = new WebRequest(
                    rule.getURL().toURI().resolve("job/probe/build").toURL(), HttpMethod.POST);
            String wrongIssuer = token(key, b -> b.issuer("https://wrong.example"));
            who.setAdditionalHeader("Authorization", "Bearer " + wrongIssuer);
            assertTrue(client.loadWebResponse(who).getContentAsString().contains("\"name\":\"bob\""));
            for (String header : List.of("Bearer " + wrongIssuer, "bEaReR malformed")) {
                build.setAdditionalHeader("Authorization", header);
                assertEquals(403, client.loadWebResponse(build).getStatusCode());
            }
            rule.waitUntilNoActivity();
            assertNull(job.getLastBuild());

            issuer.setRequireBearerAccessToken(true);
            who.setAdditionalHeader("Authorization", "bearer malformed");
            assertEquals(401, client.loadWebResponse(who).getStatusCode());
            var resource = new ProtectedResourceMetadata("/whoAmI/api/json");
            resource.setAuthorizationServer(ISSUER);
            config.setProtectedResources(List.of(resource));
            var challenge = client.loadWebResponse(who);
            assertEquals(401, challenge.getStatusCode());
            assertTrue(challenge.getResponseHeaderValue("WWW-Authenticate").contains("resource_metadata="));
            assertTrue(challenge.getContentAsString().contains("invalid_token"));
            who.setAdditionalHeader("Authorization", "bEaReR " + token(key, b -> {}));
            assertTrue(client.loadWebResponse(who).getContentAsString().contains("\"name\":\"alice\""));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void validatesAccessTokensAndPreservesUserPermissionsAndApiTokens(JenkinsRule rule) throws Exception {
        var key = new RSAKeyGenerator(2048).keyID("signing-key").generate();
        var otherKey = new RSAKeyGenerator(2048).keyID("other-key").generate();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        serveKeys(server, "/keys", key);
        serveKeys(server, "/other-keys", otherKey);
        server.start();
        try {
            var issuer = new Issuer("http://127.0.0.1:" + server.getAddress().getPort() + "/keys", AUDIENCE, "/**");
            issuer.setExpectedIssuer(ISSUER);
            issuer.setRequireBearerAccessToken(true);
            var config = JwtBearerTokenFilterConfiguration.getInstance();
            config.setIssuers(List.of(issuer));
            rule.jenkins.setSecurityRealm(rule.createDummySecurityRealm());
            rule.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                    .grant(Jenkins.ADMINISTER)
                    .everywhere()
                    .to("alice", "api-user")
                    .grant(Jenkins.READ, Item.READ)
                    .everywhere()
                    .to("bob"));
            var job = rule.createFreeStyleProject("probe");
            job.addProperty(new ParametersDefinitionProperty(new StringParameterDefinition("TASK", "probe")));

            String valid = token(key, b -> {});
            var request = (HttpServletRequest) Proxy.newProxyInstance(
                    getClass().getClassLoader(),
                    new Class<?>[] {HttpServletRequest.class},
                    (proxy, method, arguments) -> switch (method.getName()) {
                        case "getRequestURI" -> "/job/probe/buildWithParameters";
                        case "getContextPath" -> "";
                        case "getHeader" -> "Bearer " + valid;
                        default -> null;
                    });
            var response = (HttpServletResponse) Proxy.newProxyInstance(
                    getClass().getClassLoader(),
                    new Class<?>[] {HttpServletResponse.class},
                    (proxy, method, arguments) -> null);
            var invocations = new AtomicInteger();
            assertThrows(
                    ServletException.class,
                    () -> new JwtBearerTokenCrumbExclusion().process(request, response, (req, resp) -> {
                        invocations.incrementAndGet();
                        throw new ServletException("downstream-failure");
                    }));
            assertEquals(1, invocations.get());
            var who = request(rule, "whoAmI/api/json", "Bearer " + valid, false);
            assertEquals(200, who.statusCode());
            assertTrue(who.body().contains("\"name\":\"alice\""));
            var build = request(rule, "job/probe/buildWithParameters?TASK=probe", "bEaReR " + valid, true);
            assertEquals(201, build.statusCode(), build.body());
            rule.waitUntilNoActivity();
            assertEquals(1, job.getLastBuild().getNumber());
            assertEquals(
                    "alice",
                    job.getLastBuild().getCause(Cause.UserIdCause.class).getUserId());

            String readOnly = token(key, b -> b.subject("id-bob").claim("preferred_username", "bob"));
            assertEquals(
                    200,
                    request(rule, "whoAmI/api/json", "Bearer " + readOnly, false)
                            .statusCode());
            assertEquals(
                    403,
                    request(rule, "job/probe/buildWithParameters", "Bearer " + readOnly, true)
                            .statusCode());

            List<Consumer<JWTClaimsSet.Builder>> invalid = List.of(
                    b -> b.issuer("https://wrong.example"),
                    b -> b.issuer(null),
                    b -> b.audience("other"),
                    b -> b.expirationTime(null),
                    b -> b.expirationTime(new Date(1)),
                    b -> b.notBeforeTime(new Date(System.currentTimeMillis() + 300_000)),
                    b -> b.issueTime(new Date(System.currentTimeMillis() + 300_000)),
                    b -> b.subject(null),
                    b -> b.claim("typ", "ID"),
                    b -> b.claim("typ", null),
                    b -> b.claim("preferred_username", null),
                    b -> b.claim("preferred_username", ""));
            for (var change : invalid) {
                String bad = token(key, change);
                assertEquals(
                        401,
                        request(rule, "whoAmI/api/json", "Bearer " + bad, false).statusCode());
                assertEquals(
                        401,
                        request(rule, "job/probe/buildWithParameters", "Bearer " + bad, true)
                                .statusCode());
            }
            assertEquals(
                    401,
                    request(rule, "whoAmI/api/json", "Bearer " + token(otherKey, b -> {}), false)
                            .statusCode());
            assertEquals(
                    401,
                    request(rule, "whoAmI/api/json", "Bearer malformed", false).statusCode());

            issuer.setExpectedIssuer(null);
            assertEquals(
                    401,
                    request(rule, "whoAmI/api/json", "Bearer " + valid, false).statusCode());
            issuer.setExpectedIssuer(ISSUER);
            issuer.setAllowedAudience("");
            assertEquals(
                    401,
                    request(rule, "whoAmI/api/json", "Bearer " + valid, false).statusCode());
            issuer.setAllowedAudience("wrong-audience");
            var second =
                    new Issuer("http://127.0.0.1:" + server.getAddress().getPort() + "/other-keys", AUDIENCE, "/**");
            second.setExpectedIssuer(ISSUER);
            second.setRequireBearerAccessToken(true);
            config.setIssuers(List.of(issuer, second));
            assertEquals(
                    401,
                    request(rule, "job/probe/buildWithParameters", "Bearer " + valid, true)
                            .statusCode());
            issuer.setAllowedAudience(AUDIENCE);
            config.setIssuers(List.of(issuer));

            String apiToken = User.getById("api-user", true)
                    .getProperty(ApiTokenProperty.class)
                    .getTokenStore()
                    .generateNewToken("compatibility-test")
                    .plainValue;
            String basic = "Basic "
                    + Base64.getEncoder().encodeToString(("api-user:" + apiToken).getBytes(StandardCharsets.UTF_8));
            assertEquals(200, request(rule, "whoAmI/api/json", basic, false).statusCode());
            assertEquals(1, job.getLastBuild().getNumber());
        } finally {
            server.stop(0);
        }
    }
}
