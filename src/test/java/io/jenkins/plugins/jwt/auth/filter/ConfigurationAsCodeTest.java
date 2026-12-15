package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.*;

import io.jenkins.plugins.casc.misc.ConfiguredWithCode;
import io.jenkins.plugins.casc.misc.JenkinsConfiguredWithCodeRule;
import io.jenkins.plugins.casc.misc.junit.jupiter.WithJenkinsConfiguredWithCode;
import java.util.List;
import org.junit.jupiter.api.Test;

@WithJenkinsConfiguredWithCode
class ConfigurationAsCodeTest {

    @Test
    @ConfiguredWithCode("configuration-as-code.yml")
    void shouldSupportConfigurationAsCode(JenkinsConfiguredWithCodeRule jenkinsRule) {
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        assertNotNull(config, "Configuration instance should not be null");
        List<ProtectedResourceMetadata> protectedResources = config.getProtectedResources();
        assertEquals(
                2, protectedResources.size(), "Protected resources should be loaded from configuration-as-code.yml");
        assertEquals("/mcp", protectedResources.get(0).getPath(), "First protected resource path should match");
        assertEquals(
                "https://auth.example.com",
                protectedResources.get(0).getAuthorizationServer(),
                "First protected resource auth server should match");
        assertEquals(
                List.of("mcp:read", "mcp:write"),
                protectedResources.get(0).getScopesSupported(),
                "First protected resource scopes should match");
        assertEquals("/me", protectedResources.get(1).getPath(), "Second protected resource path should match");
        assertEquals(
                "https://auth2.example.com",
                protectedResources.get(1).getAuthorizationServer(),
                "Second protected resource auth server should match");
        assertTrue(
                protectedResources.get(1).getScopesSupported().isEmpty(),
                "Second protected resource should have empty scopes");

        List<Issuer> issuers = config.getIssuers();
        assertNotNull(issuers, "Issuers should not be null");
        assertEquals(2, issuers.size(), "Should have 2 issuers from configuration-as-code.yml");

        // Verify first issuer
        Issuer issuer1 = issuers.get(0);
        assertEquals(
                "https://keycloak-casc-test.example.com/realms/jenkins/protocol/openid-connect/certs",
                issuer1.getJwksUrl(),
                "First issuer JWKS URL should be loaded from configuration-as-code.yml");
        assertEquals(
                "jenkins-casc-test2",
                issuer1.getAllowedAudience(),
                "First issuer allowed audience should be loaded from configuration-as-code.yml");
        assertEquals(
                "/mcp/**",
                issuer1.getProtectedPaths(),
                "First issuer protected paths should be loaded from configuration-as-code.yml");
        assertEquals(
                "sub",
                issuer1.getUsernameClaim(),
                "First issuer username claim should be loaded from configuration-as-code.yml");
        assertEquals(
                "full_name",
                issuer1.getNameClaim(),
                "First issuer name claim should be loaded from configuration-as-code.yml");
        assertEquals(
                "mail",
                issuer1.getEmailClaim(),
                "First issuer email claim should be loaded from configuration-as-code.yml");
        assertEquals(
                "roles",
                issuer1.getGroupsClaim(),
                "First issuer groups claim should be loaded from configuration-as-code.yml");
        assertTrue(
                issuer1.isGroupsFromSecurityRealm(),
                "First issuer groupsFromSecurityRealm should be loaded from configuration-as-code.yml");

        assertEquals("https://keycloak-casc-test.example.com/realms/jenkins", issuer1.getExpectedIssuer());
        assertEquals("jobs.read jobs.build", issuer1.getRequiredScopes());
        assertEquals("POST", issuer1.getAllowedMethods());
        assertEquals("PS256", issuer1.getSigningAlgorithm());
        assertEquals("token_use=access", issuer1.getAccessTokenMarker());
        assertEquals("permissions", issuer1.getScopeClaim());
        assertEquals("builders,readers", issuer1.getAllowedGroups());
        assertTrue(issuer1.isRequireBearer());

        // Verify second issuer
        Issuer issuer2 = issuers.get(1);
        assertEquals(
                "https://keycloak-casc-test.other.com/realms/jenkins/protocol/openid-connect/certs",
                issuer2.getJwksUrl(),
                "Second issuer JWKS URL should be loaded from configuration-as-code.yml");
        assertEquals(
                "jenkins-casc-test2",
                issuer2.getAllowedAudience(),
                "Second issuer allowed audience should be loaded from configuration-as-code.yml");
        assertEquals(
                "/**/api/**",
                issuer2.getProtectedPaths(),
                "Second issuer protected paths should be loaded from configuration-as-code.yml");
        assertEquals("RS256", issuer2.getSigningAlgorithm());
        assertEquals("GET", issuer2.getAllowedMethods());
        assertEquals("scope", issuer2.getScopeClaim());
        assertFalse(issuer2.isRequireBearer());
        assertEquals("sub", issuer2.getEffectiveUsernameClaim());
        assertNull(issuer2.getUsernameClaim(), "Second issuer username claim should be null (use default)");
        assertNull(issuer2.getNameClaim(), "Second issuer name claim should be null (use default)");
        assertNull(issuer2.getEmailClaim(), "Second issuer email claim should be null (use default)");
        assertNull(issuer2.getGroupsClaim(), "Second issuer groups claim should be null (use default)");
        assertFalse(
                issuer2.isGroupsFromSecurityRealm(), "Second issuer groupsFromSecurityRealm should default to false");
    }

    @Test
    @ConfiguredWithCode("configuration-as-code-optional-audience.yml")
    void legacyPolicyWithoutAudienceLoadsButCannotAuthenticate(JenkinsConfiguredWithCodeRule jenkinsRule) {
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        assertNotNull(config, "Configuration instance should not be null");

        List<Issuer> issuers = config.getIssuers();
        assertNotNull(issuers, "Issuers should not be null");
        assertEquals(2, issuers.size(), "Should have 2 issuers from configuration-as-code-optional-audience.yml");

        Issuer issuer1 = issuers.get(0);
        assertEquals(
                "https://keycloak-casc-test.example.com/realms/jenkins/protocol/openid-connect/certs",
                issuer1.getJwksUrl(),
                "First issuer JWKS URL should be loaded from configuration-as-code-optional-audience.yml");
        assertFalse(TokenPolicy.matchesIssuer("issuer", issuer1.getAllowedAudience(), "issuer", List.of("aud")));
        assertNull(
                issuer1.getAllowedAudience(),
                "First issuer allowed audience should be null when omitted in configuration-as-code-optional-audience.yml");
        assertEquals(
                "/mcp/**",
                issuer1.getProtectedPaths(),
                "First issuer protected paths should be loaded from configuration-as-code-optional-audience.yml");

        Issuer issuer2 = issuers.get(1);
        assertEquals(
                "https://keycloak-casc-test.other.com/realms/jenkins/protocol/openid-connect/certs",
                issuer2.getJwksUrl(),
                "Second issuer JWKS URL should be loaded from configuration-as-code-optional-audience.yml");
        assertEquals(
                "jenkins-casc-test2",
                issuer2.getAllowedAudience(),
                "Second issuer allowed audience should be loaded from configuration-as-code-optional-audience.yml");
        assertEquals(
                "/**/api/**",
                issuer2.getProtectedPaths(),
                "Second issuer protected paths should be loaded from configuration-as-code-optional-audience.yml");
    }
}
