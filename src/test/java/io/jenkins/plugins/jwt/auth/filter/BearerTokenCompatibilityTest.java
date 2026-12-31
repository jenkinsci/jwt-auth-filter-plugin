package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import hudson.model.User;
import hudson.tasks.Mailer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class BearerTokenCompatibilityTest {
    private final HttpClient client = HttpClient.newHttpClient();
    private URI endpoint;
    private ECKey key;
    private Issuer issuer;

    @BeforeEach
    void configure(JenkinsRule rule, @TempDir Path directory) throws Exception {
        rule.jenkins.setSecurityRealm(rule.createDummySecurityRealm());
        rule.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy());
        endpoint = rule.getURL().toURI().resolve("whoAmI/api/json");
        key = new ECKeyGenerator(Curve.P_256).keyID("current").generate();
        ECKey previous = new ECKeyGenerator(Curve.P_256).keyID("previous").generate();
        JWKSet keys = new JWKSet(List.of(previous.toPublicJWK(), key.toPublicJWK()));
        Path jwks = Files.writeString(directory.resolve("keys.json"), keys.toString());
        issuer = new Issuer(jwks.toUri().toString(), "jenkins", endpoint.getPath());
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(issuer));
    }

    @Test
    void minimalTokenNeedsNoIssuerSubjectTypeOrTimestamps() throws Exception {
        assertIdentity("alice", claims());
    }

    @Test
    void optionalAudienceAllowsTokenWithoutAudience() throws Exception {
        issuer.setAllowedAudience(null);
        assertIdentity("alice", new JWTClaimsSet.Builder().claim("preferred_username", "alice"));
    }

    @Test
    void acceptsNonBearerPayloadTypeAndProviderIssuerByDefault() throws Exception {
        assertIdentity(
                "alice", claims().issuer("https://provider.example/realm").claim("typ", "ID"));
    }

    @Test
    void futureNotBeforeIsIgnoredByDefault() throws Exception {
        assertIdentity("alice", claims().notBeforeTime(Date.from(Instant.now().plusSeconds(600))));
    }

    @Test
    void acceptsIssueTimeWithinClockSkew() throws Exception {
        assertIdentity("alice", claims().issueTime(Date.from(Instant.now().plusSeconds(30))));
    }

    @Test
    void rejectsIssueTimeBeyondClockSkew() throws Exception {
        assertRejected(claims().issueTime(Date.from(Instant.now().plusSeconds(120))));
    }

    @Test
    void expirationDoesNotGetTheIssueTimeTolerance() throws Exception {
        assertRejected(claims().expirationTime(Date.from(Instant.now().minusSeconds(10))));
    }

    @Test
    void configuredAudienceRequiresAnExactMatch() throws Exception {
        assertRejected(new JWTClaimsSet.Builder().claim("preferred_username", "alice"));
        assertRejected(claims().audience(List.of("Jenkins", "jenkins-api")));
        assertIdentity("alice", claims().audience(List.of("other", "jenkins")));
    }

    @Test
    void subjectDoesNotReplaceMissingOrEmptyUsername() throws Exception {
        assertRejected(new JWTClaimsSet.Builder().audience("jenkins").subject("alice"));
        assertRejected(claims().claim("preferred_username", "").subject("alice"));
    }

    @Test
    void matchingKeyIdAloneIsInsufficient() throws Exception {
        key = new ECKeyGenerator(Curve.P_256).keyID("current").generate();
        assertRejected(claims());
    }

    @Test
    void triesNextMatchingIssuerAfterAudienceOrUsernameMismatch() throws Exception {
        Issuer other = new Issuer(issuer.getJwksUrl(), "other", endpoint.getPath());
        other.setUsernameClaim("sub");
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(other, issuer));
        assertIdentity("alice", claims().subject("bob"));
        assertIdentity("alice", claims().audience(List.of("other", "jenkins")));
        assertIdentity("bob", claims().audience(List.of("other", "jenkins")).subject("bob"));
    }

    @Test
    void issuerForAnotherPathCannotSupplyTheAudience() throws Exception {
        Issuer other = new Issuer(issuer.getJwksUrl(), "other", "/elsewhere/**");
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(other, issuer));
        assertRejected(claims().audience("other"));
    }

    @Test
    void customMappingsOverrideDefaultsAndBlankProfileClaimsPreserveExistingValues() throws Exception {
        issuer.setUsernameClaim("sub");
        issuer.setNameClaim("display");
        issuer.setEmailClaim("mail");
        issuer.setGroupsClaim("roles");
        JSONObject identity = whoAmI(claims().subject("bob")
                .claim("display", "Bob Smith")
                .claim("mail", "bob@example.org")
                .claim("groups", "ignored")
                .claim("roles", List.of("dev", "ops")));
        assertEquals("bob", identity.getString("name"));
        var authorities = identity.getJSONArray("authorities");
        assertTrue(authorities.contains("dev"));
        assertTrue(authorities.contains("ops"));
        assertFalse(authorities.contains("ignored"));
        assertNull(User.getById("alice", false));
        assertIdentity("bob", claims().subject("bob").claim("display", " ").claim("mail", " "));
        User user = User.getById("bob", false);
        assertEquals("Bob Smith", user.getFullName());
        assertEquals(
                "bob@example.org", user.getProperty(Mailer.UserProperty.class).getAddress());
    }

    @Test
    void getRequiresAudienceAndSignatureFromTheSameIssuer(@TempDir Path directory) throws Exception {
        ECKey otherKey = new ECKeyGenerator(Curve.P_256).keyID("current").generate();
        Path otherKeys =
                Files.writeString(directory.resolve("other.json"), new JWKSet(otherKey.toPublicJWK()).toString());
        Issuer other = new Issuer(otherKeys.toUri().toString(), "other", endpoint.getPath());
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(other, issuer));
        assertRejected(claims().audience("other"));
        assertIdentity("alice", claims().audience(List.of("other", "jenkins")));
    }

    @Test
    void postWithoutCrumbStillChecksAudienceAfterSignatureVerification() throws Exception {
        assertEquals("anonymous", whoAmI(claims().audience("other"), "POST").getString("name"));
        assertNull(User.getById("alice", false));
        assertEquals("alice", whoAmI(claims(), "POST").getString("name"));
    }

    private static JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder().audience("jenkins").claim("preferred_username", "alice");
    }

    private void assertRejected(JWTClaimsSet.Builder claims) throws Exception {
        assertIdentity("anonymous", claims);
        assertNull(User.getById("alice", false));
    }

    private void assertIdentity(String expected, JWTClaimsSet.Builder claims) throws Exception {
        assertEquals(expected, whoAmI(claims).getString("name"));
    }

    private JSONObject whoAmI(JWTClaimsSet.Builder claims) throws Exception {
        return whoAmI(claims, "GET");
    }

    private JSONObject whoAmI(JWTClaimsSet.Builder claims, String method) throws Exception {
        SignedJWT token = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID()).build(), claims.build());
        token.sign(new ECDSASigner(key));
        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .method(method, HttpRequest.BodyPublishers.noBody())
                .header("Authorization", "Bearer " + token.serialize())
                .build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return JSONObject.fromObject(response.body());
    }
}
