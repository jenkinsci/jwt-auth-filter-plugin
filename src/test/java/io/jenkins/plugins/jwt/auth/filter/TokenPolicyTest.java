package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TokenPolicyTest {
    @Test
    void requiresExactIssuerAndAudience() {
        assertTrue(TokenPolicy.matchesIssuer("issuer", "jenkins", "issuer", List.of("other", "jenkins")));
        assertFalse(TokenPolicy.matchesIssuer("issuer", "jenkins", "issuer/", List.of("jenkins")));
        assertFalse(TokenPolicy.matchesIssuer("issuer", "jenkins", "issuer", List.of("other")));
        assertFalse(TokenPolicy.matchesIssuer("issuer", "jenkins", "issuer", null));
        assertFalse(TokenPolicy.matchesIssuer(null, "jenkins", null, List.of("jenkins")));
        assertFalse(TokenPolicy.matchesIssuer("issuer", "", "issuer", List.of("")));
    }

    @Test
    void enforcesWindowIncludingBoundaryInstants() {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        Date past = Date.from(now.minusSeconds(1));
        Date current = Date.from(now);
        Date future = Date.from(now.plusSeconds(120));
        assertTrue(TokenPolicy.validTimes(past, null, future, now));
        assertTrue(TokenPolicy.validTimes(current, current, future, now));
        assertFalse(TokenPolicy.validTimes(past, null, null, now));
        assertFalse(TokenPolicy.validTimes(null, null, future, now));
        assertFalse(TokenPolicy.validTimes(past, null, current, now));
        assertFalse(TokenPolicy.validTimes(past, future, future, now));
        assertFalse(TokenPolicy.validTimes(Date.from(now.plusSeconds(61)), null, future, now));
        assertFalse(TokenPolicy.validTimes(future, null, future, now));
    }

    @Test
    void requiresAPositiveAccessTokenMarker() {
        Map<String, Object> claims = Map.of("token_use", "access");
        assertTrue(TokenPolicy.accessToken("at+jwt", null, claims));
        assertTrue(TokenPolicy.accessToken("application/at+jwt", null, claims));
        assertFalse(TokenPolicy.accessToken(null, null, claims));
        assertFalse(TokenPolicy.accessToken("JWT", null, claims));
        assertTrue(TokenPolicy.accessToken("JWT", "token_use=access", claims));
        assertFalse(TokenPolicy.accessToken("JWT", "token_use=access", Map.of("token_use", "id")));
        assertFalse(TokenPolicy.accessToken("JWT", "token_use=access", Map.of()));
        assertFalse(TokenPolicy.accessToken("JWT", "token_use=", claims));
        assertFalse(TokenPolicy.accessToken("JWT", "token_use", claims));
    }

    @Test
    void enforcesCompleteScopeAndMethodSets() {
        assertTrue(TokenPolicy.hasScopes("jobs.read jobs.build", "jobs.build jobs.read"));
        assertTrue(TokenPolicy.hasScopes("jobs.read", List.of("jobs.read", "jobs.build")));
        assertFalse(TokenPolicy.hasScopes("jobs.read jobs.build", "jobs.read"));
        assertFalse(TokenPolicy.hasScopes("jobs.read", "jobs.readonly"));
        assertFalse(TokenPolicy.hasScopes("jobs.read", List.of("jobs.read", 1)));
        assertFalse(TokenPolicy.hasScopes("jobs.read", null));
        assertFalse(TokenPolicy.hasScopes("", "jobs.read"));
        assertTrue(TokenPolicy.acceptsMethod("GET, HEAD", "HEAD"));
        assertFalse(TokenPolicy.acceptsMethod("GET", "POST"));
        assertFalse(TokenPolicy.acceptsMethod("GET,*", "GET"));
        assertFalse(TokenPolicy.acceptsMethod(null, "GET"));
    }

    @Test
    void requiresUnambiguousExistingUserIds() {
        assertTrue(TokenPolicy.validUsername("alice@example.test"));
        assertFalse(TokenPolicy.validUsername("SYSTEM"));
        assertFalse(TokenPolicy.validUsername("anonymous"));
        assertFalse(TokenPolicy.validUsername(" alice"));
        assertFalse(TokenPolicy.validUsername("alice\n"));
        assertFalse(TokenPolicy.validUsername(null));
    }

    @Test
    void rejectsUnsafeOrOversizedKeySources() throws IOException {
        assertTrue(JwksEndpoint.isValid("https://keys.example.test/issuer.json"));
        assertFalse(JwksEndpoint.isValid("http://keys.example.test"));
        assertFalse(JwksEndpoint.isValid("https://user@keys.example.test"));
        assertFalse(JwksEndpoint.isValid("https://keys.example.test/#section"));
        assertFalse(JwksEndpoint.isValid("file:///keys.json"));
        assertFalse(JwksEndpoint.isValid("https:/invalid"));
        assertFalse(JwksEndpoint.isValid(null));
        assertTrue(JwksEndpoint.read(new ByteArrayInputStream(new byte[0])).isEmpty());
        assertThrows(IOException.class, () -> JwksEndpoint.read(new ByteArrayInputStream(new byte[262145])));
    }
}
