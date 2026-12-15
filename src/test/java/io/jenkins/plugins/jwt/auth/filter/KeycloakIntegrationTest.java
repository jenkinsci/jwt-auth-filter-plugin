package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import hudson.model.User;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jenkins.security.ApiTokenProperty;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

/**
 * Integration tests for JWT Bearer Token authentication using a real Keycloak instance via Testcontainers.
 * Two realms are imported into a single Keycloak container to cover multi-issuer scenarios.
 */
@WithJenkins
@Testcontainers(disabledWithoutDocker = true)
class KeycloakIntegrationTest {

    private static final String REALM_1 = "jenkins-test";
    private static final String CLIENT_ID_1 = "jenkins";
    // Client in realm1 without an audience protocol mapper (used to produce tokens without aud=jenkins)
    private static final String CLIENT_NO_AUD_ID = "jenkins-no-aud";

    private static final String REALM_2 = "jenkins-test-2";
    private static final String CLIENT_ID_2 = "jenkins2";

    // Intentionally simple credentials used only within the isolated test container
    private static final String TEST_USERNAME_1 = "testuser";
    private static final String TEST_PASSWORD_1 = "testpass";
    private static final String TEST_USERNAME_2 = "testuser2";
    private static final String TEST_PASSWORD_2 = "testpass2";

    private static KeycloakContainer keycloak;

    @BeforeAll
    static void startKeycloak() {
        keycloak = new KeycloakContainer(DockerImageName.parse("quay.io/keycloak/keycloak:26.6.1"))
                .withRealmImportFile("jenkins-test.json")
                .withRealmImportFile("jenkins-test-2.json")
                .withStartupAttempts(3)
                .withStartupTimeout(Duration.ofMinutes(1));
        keycloak.start();
    }

    @AfterAll
    static void stopKeycloak() {
        if (keycloak != null) {
            keycloak.stop();
        }
    }

    @Test
    void shouldReturn200WithValidJwtToken(JenkinsRule jenkinsRule) throws Exception {
        configureJenkins(jenkinsRule, REALM_1, CLIENT_ID_1, "/**");

        String token = getAccessToken(REALM_1, CLIENT_ID_1, TEST_USERNAME_1, TEST_PASSWORD_1);
        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", token);

        assertEquals(200, statusCode, "Should return 200 with a valid JWT token");
    }

    @Test
    void shouldReturn401Or403WithoutToken(JenkinsRule jenkinsRule) throws Exception {
        configureJenkins(jenkinsRule, REALM_1, CLIENT_ID_1, "/**");

        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", null);

        assertTrue(
                statusCode == 401 || statusCode == 403,
                "Should return 401 or 403 when no JWT token is provided, got: " + statusCode);
    }

    @Test
    void shouldReturn401Or403WithInvalidToken(JenkinsRule jenkinsRule) throws Exception {
        configureJenkins(jenkinsRule, REALM_1, CLIENT_ID_1, "/**");

        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", "invalid.jwt.token");

        assertTrue(
                statusCode == 401 || statusCode == 403,
                "Should return 401 or 403 with an invalid JWT token, got: " + statusCode);
    }

    @Test
    void shouldReturn401Or403WithWrongAudience(JenkinsRule jenkinsRule) throws Exception {
        // Issuer expects "wrong-audience" but the token will carry aud=["jenkins"]
        configureJenkins(jenkinsRule, REALM_1, "wrong-audience", "/**");

        String token = getAccessToken(REALM_1, CLIENT_ID_1, TEST_USERNAME_1, TEST_PASSWORD_1);
        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", token);

        assertTrue(
                statusCode == 401 || statusCode == 403,
                "Should return 401 or 403 when token audience doesn't match issuer, got: " + statusCode);
    }

    @Test
    void shouldReturn401Or403WithMissingAudience(JenkinsRule jenkinsRule) throws Exception {
        // Issuer expects "jenkins" but the token from jenkins-no-aud client won't include that audience
        configureJenkins(jenkinsRule, REALM_1, CLIENT_ID_1, "/**");

        String token = getAccessToken(REALM_1, CLIENT_NO_AUD_ID, TEST_USERNAME_1, TEST_PASSWORD_1);
        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", token);

        assertTrue(
                statusCode == 401 || statusCode == 403,
                "Should return 401 or 403 when token has no matching audience, got: " + statusCode);
    }

    @Test
    void shouldReturn401Or403WithMissingUsernameClaim(JenkinsRule jenkinsRule) throws Exception {
        // Configure issuer with a username claim that is absent from the token
        Issuer issuer = keycloakIssuer(REALM_1, CLIENT_ID_1, "/**");
        issuer.setUsernameClaim("nonexistent_claim");
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        config.setIssuers(List.of(issuer));
        enableSecurityRealm(jenkinsRule);

        String token = getAccessToken(REALM_1, CLIENT_ID_1, TEST_USERNAME_1, TEST_PASSWORD_1);
        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", token);

        assertTrue(
                statusCode == 401 || statusCode == 403,
                "Should return 401 or 403 when username claim is missing from token, got: " + statusCode);
    }

    @Test
    void shouldReturn200WithFirstIssuerOnItsProtectedPath(JenkinsRule jenkinsRule) throws Exception {
        configureTwoIssuers(jenkinsRule);

        // Realm1 token on issuer1's path -> issuer1 validates it
        String token = getAccessToken(REALM_1, CLIENT_ID_1, TEST_USERNAME_1, TEST_PASSWORD_1);
        int statusCode = sendRequest(jenkinsRule.getURL() + "api/json", token);

        assertEquals(200, statusCode, "Realm1 token should return 200 on issuer1's protected path");
    }

    @Test
    void shouldReturn200WithSecondIssuerOnItsProtectedPath(JenkinsRule jenkinsRule) throws Exception {
        configureTwoIssuers(jenkinsRule);

        // Realm2 token on issuer2's path -> issuer2 validates it
        String token = getAccessToken(REALM_2, CLIENT_ID_2, TEST_USERNAME_2, TEST_PASSWORD_2);
        int statusCode = sendRequest(jenkinsRule.getURL() + "view/all/api/json", token);

        assertEquals(200, statusCode, "Realm2 token should return 200 on issuer2's protected path");
    }

    @Test
    void shouldReturn401Or403WithFirstIssuerTokenOnSecondIssuerPath(JenkinsRule jenkinsRule) throws Exception {
        configureTwoIssuers(jenkinsRule);

        // Realm1 token on issuer2's path: issuer1 doesn't protect that path,
        // issuer2 does but cannot validate realm1's token (wrong audience + wrong JWKS)
        String token = getAccessToken(REALM_1, CLIENT_ID_1, TEST_USERNAME_1, TEST_PASSWORD_1);
        int statusCode = sendRequest(jenkinsRule.getURL() + "view/all/api/json", token);

        assertTrue(
                statusCode == 401 || statusCode == 403,
                "Realm1 token should be rejected on issuer2's path, got: " + statusCode);
    }

    @Test
    void shouldAddProtectedResourceChallengeOnlyOnProtectedEndpoint(JenkinsRule jenkinsRule) throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        HttpResponse<String> protectedResponse =
                sendRequestWithResponse(jenkinsRule.getURL() + "whoAmI/api/json", null);
        HttpResponse<String> unprotectedResponse = sendRequestWithResponse(jenkinsRule.getURL() + "api/json", null);

        String expectedMetadataUrl = trimTrailingSlash(jenkinsRule.getURL().toString())
                + "/.well-known/oauth-protected-resource/whoAmI/api/json";
        assertEquals(401, protectedResponse.statusCode(), "Protected endpoint without token should return 401");
        assertEquals(
                "Bearer resource_metadata=\"" + expectedMetadataUrl + "\"",
                protectedResponse.headers().firstValue("WWW-Authenticate").orElse(null),
                "Protected endpoint should include resource metadata challenge");
        JSONObject unauthorizedBody = JSONObject.fromObject(protectedResponse.body());
        assertEquals(
                "unauthorized", unauthorizedBody.getString("error"), "Error code should match unauthorized response");
        assertEquals(
                "Authentication required",
                unauthorizedBody.getString("error_description"),
                "Error description should explain authentication requirement");
        assertFalse(
                unprotectedResponse.headers().firstValue("WWW-Authenticate").isPresent(),
                "Unprotected endpoint should not include resource metadata challenge");
    }

    @Test
    void shouldReturnProtectedResourceMetadataForProtectedResource(JenkinsRule jenkinsRule) throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        HttpResponse<String> metadataResponse = sendRequestWithResponse(
                jenkinsRule.getURL() + ".well-known/oauth-protected-resource/whoAmI/api/json", null);
        JSONObject metadata = JSONObject.fromObject(metadataResponse.body());

        assertEquals(200, metadataResponse.statusCode(), "Metadata endpoint should return 200");
        assertFalse(metadata.containsKey("status"), "Metadata should be returned at top level without status wrapper");
        String rootUrl = jenkinsRule.jenkins.getRootUrl();
        assertFalse(metadata.containsKey("data"), "Metadata should be returned at top level without data wrapper");
        assertEquals(
                "%swhoAmI/api/json".formatted(rootUrl),
                metadata.getString("resource"),
                "Metadata should include protected path as resource");
        assertEquals(
                "[\"https://auth.example.com\"]",
                metadata.getJSONArray("authorization_servers").toString(),
                "Metadata should include configured authorization server");
        assertEquals(
                "[\"openid\",\"profile\",\"email\",\"roles\",\"offline_access\"]",
                metadata.getJSONArray("scopes_supported").toString(),
                "Metadata should include configured scopes");
    }

    @Test
    void shouldNotAddChallengeOnProtectedEndpointWhenValidBearerTokenIsProvided(JenkinsRule jenkinsRule)
            throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        String token = getAccessToken(REALM_1, CLIENT_ID_1, TEST_USERNAME_1, TEST_PASSWORD_1);
        HttpResponse<String> response = sendRequestWithResponse(jenkinsRule.getURL() + "whoAmI/api/json", token);

        assertEquals(200, response.statusCode(), "Protected endpoint should return 200 with valid JWT token");
        assertFalse(
                response.headers().firstValue("WWW-Authenticate").isPresent(),
                "Authenticated protected endpoint should not include resource metadata challenge");
        assertTrue(
                response.body().contains("\"name\":\"testuser\""), "whoAmI response should contain authenticated user");
    }

    @Test
    void shouldReturn401WithInvalidBearerTokenOnProtectedResource(JenkinsRule jenkinsRule) throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        HttpResponse<String> response =
                sendRequestWithResponse(jenkinsRule.getURL() + "whoAmI/api/json", "not-a-valid-jwt");

        String expectedMetadataUrl = trimTrailingSlash(jenkinsRule.getURL().toString())
                + "/.well-known/oauth-protected-resource/whoAmI/api/json";
        assertEquals(401, response.statusCode(), "Protected endpoint with invalid token should return 401");
        String wwwAuth = response.headers().firstValue("WWW-Authenticate").orElse(null);
        assertNotNull(wwwAuth, "Should include WWW-Authenticate header");
        assertTrue(
                wwwAuth.contains("resource_metadata=\"" + expectedMetadataUrl + "\""),
                "Should include resource metadata URL");
        assertTrue(wwwAuth.contains("error=\"invalid_token\""), "Should include invalid_token error code");
        JSONObject body = JSONObject.fromObject(response.body());
        assertEquals("invalid_token", body.getString("error"), "Error code should be invalid_token");
    }

    @Test
    void shouldReturn401WithExpiredBearerTokenOnProtectedResource(JenkinsRule jenkinsRule) throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        RSAKey key = new RSAKeyGenerator(2048).keyID("current").generate();
        String issuer = "https://issuer.example.test";
        String path = jenkinsRule.getURL().getPath() + "whoAmI/api/json";
        Issuer policy = new TestIssuer(issuer, CLIENT_ID_1, path, url -> new JWKSet(key.toPublicJWK()));
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(policy));
        String expiredToken = TestIssuer.sign(
                key,
                new JWTClaimsSet.Builder()
                        .issuer(issuer)
                        .subject(TEST_USERNAME_1)
                        .audience(CLIENT_ID_1)
                        .claim("scope", "jobs.read")
                        .issueTime(new Date(System.currentTimeMillis() - 7_200_000))
                        .expirationTime(new Date(System.currentTimeMillis() - 3_600_000))
                        .build());
        assertEquals(
                "invalid_time",
                JwtAuthenticator.authenticate(expiredToken, "GET", List.of(policy))
                        .reason());
        HttpResponse<String> response = sendRequestWithResponse(jenkinsRule.getURL() + "whoAmI/api/json", expiredToken);

        String expectedMetadataUrl = trimTrailingSlash(jenkinsRule.getURL().toString())
                + "/.well-known/oauth-protected-resource/whoAmI/api/json";
        assertEquals(401, response.statusCode(), "Protected endpoint with expired token should return 401");
        String wwwAuth = response.headers().firstValue("WWW-Authenticate").orElse(null);
        assertNotNull(wwwAuth, "Should include WWW-Authenticate header");
        assertTrue(
                wwwAuth.contains("resource_metadata=\"" + expectedMetadataUrl + "\""),
                "Should include resource metadata URL");
        assertTrue(wwwAuth.contains("error=\"invalid_token\""), "Should include invalid_token error code");
        JSONObject body = JSONObject.fromObject(response.body());
        assertEquals("invalid_token", body.getString("error"), "Error code should be invalid_token");
    }

    @Test
    void shouldNotAddChallengeOnProtectedEndpointWhenBasicAuthWithApiTokenIsProvided(JenkinsRule jenkinsRule)
            throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        String apiToken =
                User.getById("alice", true).getProperty(ApiTokenProperty.class).generateNewToken("test").plainValue;
        HttpResponse<String> response = sendRequestWithAuthorization(
                jenkinsRule.getURL() + "whoAmI/api/json", basicAuthorization("alice", apiToken));

        assertEquals(200, response.statusCode(), "Protected endpoint should return 200 with valid API token");
        assertFalse(
                response.headers().firstValue("WWW-Authenticate").isPresent(),
                "Basic authenticated protected endpoint should not include resource metadata challenge");
        assertTrue(response.body().contains("\"name\":\"alice\""), "whoAmI response should contain API token user");
    }

    @Test
    void shouldReturn401WithInvalidBasicAuthOnProtectedResource(JenkinsRule jenkinsRule) throws Exception {
        configureJenkinsWithProtectedResourceMetadata(jenkinsRule, "/whoAmI/api/json", "/whoAmI/api/json");

        User.getById("alice", true);
        HttpResponse<String> response = sendRequestWithAuthorization(
                jenkinsRule.getURL() + "whoAmI/api/json", basicAuthorization("alice", "not-a-valid-api-token"));

        assertEquals(401, response.statusCode(), "Protected endpoint with invalid basic credentials should return 401");
        assertFalse(
                response.body().contains("\"name\":\"alice\""),
                "Invalid basic credentials should not authenticate the user");
    }

    private static Issuer keycloakIssuer(String realm, String audience, String path) {
        String issuer = keycloak.getAuthServerUrl() + "/realms/" + realm;
        URI certificates = URI.create(issuer + "/protocol/openid-connect/certs");
        Issuer policy = new TestIssuer(issuer, audience, path, url -> JWKSet.load(certificates.toURL()));
        policy.setUsernameClaim("preferred_username");
        policy.setRequiredScopes("profile");
        policy.setAccessTokenMarker("typ=Bearer");
        return policy;
    }

    /**
     * Configures Jenkins with a single issuer whose JWKS comes from the given Keycloak realm.
     */
    private void configureJenkins(
            JenkinsRule jenkinsRule, String realm, String allowedAudience, String protectedPaths) {
        Issuer issuer = keycloakIssuer(realm, allowedAudience, protectedPaths);
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        config.setIssuers(List.of(issuer));
        enableSecurityRealm(jenkinsRule);
    }

    /**
     * Configures Jenkins with two issuers protecting different path prefixes:
     * issuer1 (realm1) protects /api/**, issuer2 (realm2) protects /view/**.
     */
    private void configureTwoIssuers(JenkinsRule jenkinsRule) throws Exception {
        // Derive the context path (e.g. "/jenkins") to build per-issuer path patterns
        String basePath = jenkinsRule.getURL().getPath().replaceAll("/$", "");

        Issuer issuer1 = keycloakIssuer(REALM_1, CLIENT_ID_1, basePath + "/api/**");

        Issuer issuer2 = keycloakIssuer(REALM_2, CLIENT_ID_2, basePath + "/view/**");

        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        config.setIssuers(List.of(issuer1, issuer2));
        enableSecurityRealm(jenkinsRule);
    }

    /**
     * Locks down Jenkins: authenticated users get full control, anonymous users have no access.
     */
    private void enableSecurityRealm(JenkinsRule jenkinsRule) {
        jenkinsRule.jenkins.setSecurityRealm(jenkinsRule.createDummySecurityRealm());
        User.getById(TEST_USERNAME_1, true);
        User.getById(TEST_USERNAME_2, true);
        FullControlOnceLoggedInAuthorizationStrategy strategy = new FullControlOnceLoggedInAuthorizationStrategy();
        strategy.setAllowAnonymousRead(false);
        jenkinsRule.jenkins.setAuthorizationStrategy(strategy);
    }

    private void configureJenkinsWithProtectedResourceMetadata(
            JenkinsRule jenkinsRule, String protectedResourcePath, String issuerProtectedPaths) throws Exception {
        String basePath = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        Issuer issuer = keycloakIssuer(REALM_1, CLIENT_ID_1, basePath + issuerProtectedPaths);

        ProtectedResourceMetadata protectedResourceMetadata = new ProtectedResourceMetadata(protectedResourcePath);
        protectedResourceMetadata.setAuthorizationServer("https://auth.example.com");
        protectedResourceMetadata.setScopesSupportedValue("openid,profile,email,roles,offline_access");

        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        config.setIssuers(List.of(issuer));
        config.setProtectedResources(List.of(protectedResourceMetadata));
        enableSecurityRealm(jenkinsRule);
    }

    /**
     * Obtains a JWT access token from Keycloak via the resource owner password credentials grant.
     */
    private String getAccessToken(String realm, String clientId, String username, String password) throws Exception {
        String tokenUrl = keycloak.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token";
        String requestBody = "grant_type=password&scope=profile"
                + "&client_id=" + URLEncoder.encode(clientId, StandardCharsets.UTF_8)
                + "&username=" + URLEncoder.encode(username, StandardCharsets.UTF_8)
                + "&password=" + URLEncoder.encode(password, StandardCharsets.UTF_8);

        HttpClient httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(tokenUrl))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(
                200,
                response.statusCode(),
                "Keycloak token request should succeed for realm=" + realm + " client=" + clientId);
        return extractJsonField(response.body(), "access_token");
    }

    /**
     * Sends a GET request to the given URL, optionally with a Bearer token.
     * Returns the HTTP response status code.
     */
    private int sendRequest(String url, String bearerToken) throws Exception {
        return sendRequestWithResponse(url, bearerToken).statusCode();
    }

    private HttpResponse<String> sendRequestWithResponse(String url, String bearerToken) throws Exception {
        return sendRequestWithAuthorization(url, bearerToken != null ? "Bearer " + bearerToken : null);
    }

    private HttpResponse<String> sendRequestWithAuthorization(String url, String authorization) throws Exception {
        HttpClient httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest.Builder requestBuilder =
                HttpRequest.newBuilder().uri(URI.create(url)).GET();
        if (authorization != null) {
            requestBuilder.header("Authorization", authorization);
        }
        return httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Extracts a string field value from a JSON object using a simple regex.
     */
    private static String extractJsonField(String json, String fieldName) {
        Pattern pattern = Pattern.compile("\"" + Pattern.quote(fieldName) + "\"\\s*:\\s*\"([^\"]+)\"");
        Matcher matcher = pattern.matcher(json);
        if (matcher.find()) {
            return matcher.group(1);
        }
        throw new IllegalStateException("Field '" + fieldName + "' not found in JSON response: " + json);
    }

    private static String basicAuthorization(String username, String password) {
        return "Basic "
                + Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    private static String trimTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }
}
