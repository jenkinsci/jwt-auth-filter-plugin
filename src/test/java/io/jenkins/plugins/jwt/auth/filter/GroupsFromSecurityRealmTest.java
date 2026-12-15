package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import hudson.model.Descriptor;
import hudson.model.User;
import hudson.security.SecurityRealm;
import hudson.security.UserMayOrMayNotExistException2;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Date;
import java.util.List;
import java.util.Map;
import jenkins.model.Jenkins;
import jenkins.security.LastGrantedAuthoritiesProperty;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/** Live role checks and explicitly allowed claim groups for browser-only realms. */
@WithJenkins
class GroupsFromSecurityRealmTest {

    private static final String ISSUER = "https://issuer.example.test";
    private static final String AUDIENCE = "jenkins";
    private static final String GROUP = "license-users";
    private static final String KNOWN_USER = "alice@example.com";
    private static final String UNKNOWN_USER = "bob@example.com";

    private static RSAKey signingKey;

    @BeforeAll
    static void createSigningKey() throws JOSEException {
        signingKey = new RSAKeyGenerator(2048).keyID("test-key").generate();
    }

    @Test
    void neverReusesGroupsFromAnEarlierLogin(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule, true);
        recordLogin(KNOWN_USER, GROUP);
        assertRejected(jenkinsRule, "unavailable for lookup");
    }

    @Test
    void liveRealmIgnoresGroupClaims(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, true, true, true);
        String token = accessToken(KNOWN_USER, List.of("other-group"));
        List<String> authorities = authorities(whoAmI(jenkinsRule, token));
        assertTrue(authorities.contains(GROUP));
        assertFalse(authorities.contains("other-group"));
    }

    @Test
    void neitherModeCreatesUnknownUsers(JenkinsRule jenkinsRule) throws Exception {
        for (boolean realm : List.of(true, false)) {
            configure(jenkinsRule, realm);
            String token = accessToken(UNKNOWN_USER, List.of(GROUP));
            assertEquals(401, get(jenkinsRule, "api/json", token).statusCode());
            assertNull(User.getById(UNKNOWN_USER, false));
        }
    }

    @Test
    void filtersUnapprovedClaimGroupsAndDoesNotEditProfiles(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule, false);
        User user = User.getById(KNOWN_USER, false);
        user.setFullName("Existing Name");
        String token = accessToken(KNOWN_USER, List.of(GROUP, "unapproved"));
        List<String> groups = authorities(whoAmI(jenkinsRule, token));
        assertTrue(groups.contains(GROUP));
        assertFalse(groups.contains("unapproved"));
        assertEquals("Existing Name", user.getFullName());
    }

    @Test
    void shouldNotGrantGroupWithoutGroupsClaimWhenOptionIsOff(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule, false);
        recordLogin(KNOWN_USER, GROUP);

        String token = accessToken(KNOWN_USER, null);

        assertEquals(
                403,
                get(jenkinsRule, "api/json", token).statusCode(),
                "Without the option, the recorded groups are not used");
        JSONObject whoAmI = whoAmI(jenkinsRule, token);
        assertEquals(KNOWN_USER, whoAmI.getString("name"));
        assertFalse(authorities(whoAmI).contains(GROUP), "Authorities: " + authorities(whoAmI));
    }

    @Test
    void shouldBeAuthenticatedWithoutGroupsClaim(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule, false);
        jenkinsRule.jenkins.setAuthorizationStrategy(
                new MockAuthorizationStrategy().grant(Jenkins.READ).everywhere().toAuthenticated());

        String token = accessToken(KNOWN_USER, null);

        assertEquals(
                200,
                get(jenkinsRule, "api/json", token).statusCode(),
                "A token without a groups claim must still give the 'authenticated' authority");
    }

    @Test
    void shouldGrantGroupFromSingleStringClaim(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule, false);

        String token = accessToken(KNOWN_USER, GROUP);

        assertEquals(200, get(jenkinsRule, "api/json", token).statusCode(), "The group grants Overall/Read");
        List<String> authorities = authorities(whoAmI(jenkinsRule, token));
        assertTrue(authorities.contains(GROUP), "Authorities: " + authorities);
        assertTrue(authorities.contains("authenticated"), "Authorities: " + authorities);
    }

    @Test
    void shouldGrantGroupsFromListClaim(JenkinsRule jenkinsRule) throws Exception {
        configure(jenkinsRule, false);

        String token = accessToken(KNOWN_USER, List.of(GROUP, "other-group"));

        List<String> authorities = authorities(whoAmI(jenkinsRule, token));
        assertTrue(authorities.contains(GROUP), "Authorities: " + authorities);
        assertTrue(authorities.contains("other-group"), "Authorities: " + authorities);
        assertTrue(authorities.contains("authenticated"), "Authorities: " + authorities);
    }

    @Test
    void shouldRejectNumberGroupsClaim(JenkinsRule jenkinsRule) throws Exception {
        assertMalformedGroupsClaimRejected(jenkinsRule, 42);
    }

    @Test
    void shouldRejectObjectGroupsClaim(JenkinsRule jenkinsRule) throws Exception {
        assertMalformedGroupsClaimRejected(jenkinsRule, Map.of("name", GROUP));
    }

    @Test
    void shouldRejectGroupsClaimWithItemThatIsNotString(JenkinsRule jenkinsRule) throws Exception {
        assertMalformedGroupsClaimRejected(jenkinsRule, List.of(GROUP, 42));
    }

    @Test
    void shouldIgnoreMalformedGroupsClaimWhenOptionIsOn(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, true, true, true);

        String token = accessToken(KNOWN_USER, 42);

        assertEquals(200, get(jenkinsRule, "api/json", token).statusCode(), "The option ignores the groups claim");
    }

    /**
     * Without the option, a groups claim that is not a string or a list of strings refuses the token. The token does
     * not get the 'authenticated' authority, and the filter does not create the user.
     */
    private static void assertMalformedGroupsClaimRejected(JenkinsRule jenkinsRule, Object groups) throws Exception {
        configure(jenkinsRule, false);
        jenkinsRule.jenkins.setAuthorizationStrategy(
                new MockAuthorizationStrategy().grant(Jenkins.READ).everywhere().toAuthenticated());

        String token = accessToken(KNOWN_USER, groups);

        int code = get(jenkinsRule, "api/json", token).statusCode();
        assertTrue(code == 401 || code == 403, "A malformed groups claim must not give access, got: " + code);
        assertEquals(401, get(jenkinsRule, "whoAmI/api/json", token).statusCode());
    }

    @Test
    void shouldAcceptActiveUserOfLookupRealmWhenOptionIsOn(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, true, true, true);

        String token = accessToken(KNOWN_USER, null);

        assertEquals(200, get(jenkinsRule, "api/json", token).statusCode(), "The realm group grants Overall/Read");
        JSONObject whoAmI = whoAmI(jenkinsRule, token);
        assertEquals(KNOWN_USER, whoAmI.getString("name"));
        assertTrue(authorities(whoAmI).contains(GROUP), "Authorities: " + authorities(whoAmI));
    }

    @Test
    void shouldRejectDisabledUserWhenOptionIsOn(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, false, true, true);
        assertRejected(jenkinsRule, "disabled");
    }

    @Test
    void claimGroupsDoNotOverrideDisabledAccountStatus(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, false, true, true);
        JwtBearerTokenFilterConfiguration.getInstance().getIssuers().get(0).setGroupsFromSecurityRealm(false);
        assertRejected(jenkinsRule, "disabled");
    }

    @Test
    void shouldRejectExpiredUserWhenOptionIsOn(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, true, false, true);
        assertRejected(jenkinsRule, "expired");
    }

    @Test
    void shouldRejectLockedUserWhenOptionIsOn(JenkinsRule jenkinsRule) throws Exception {
        configureLookupRealm(jenkinsRule, true, true, false);
        assertRejected(jenkinsRule, "locked");
    }

    /**
     * Configures a security realm that can look up the known user, with the given account status and the group.
     */
    private static void configureLookupRealm(
            JenkinsRule jenkinsRule, boolean enabled, boolean accountNonExpired, boolean accountNonLocked)
            throws Exception {
        configure(jenkinsRule, true);
        UserDetails details = new org.springframework.security.core.userdetails.User(
                KNOWN_USER,
                "",
                enabled,
                accountNonExpired,
                true,
                accountNonLocked,
                List.of(new SimpleGrantedAuthority(GROUP)));
        jenkinsRule.jenkins.setSecurityRealm(new LookupSecurityRealm(details));
    }

    private static void assertRejected(JenkinsRule jenkinsRule, String status) throws Exception {
        String token = accessToken(KNOWN_USER, null);

        int code = get(jenkinsRule, "api/json", token).statusCode();
        assertTrue(code == 401 || code == 403, "A " + status + " user must not get access, got: " + code);
        assertEquals(401, get(jenkinsRule, "whoAmI/api/json", token).statusCode());
    }

    private static void configure(JenkinsRule jenkinsRule, boolean groupsFromSecurityRealm) throws Exception {
        String basePath = jenkinsRule.getURL().getPath().replaceAll("/$", "");
        Issuer issuer = new TestIssuer(
                ISSUER, AUDIENCE, basePath + "/**/api/**", url -> new JWKSet(signingKey.toPublicJWK()));
        issuer.setAllowedGroups(GROUP + ",other-group");
        User.getById(KNOWN_USER, true).save();
        issuer.setUsernameClaim("email");
        issuer.setGroupsFromSecurityRealm(groupsFromSecurityRealm);
        JwtBearerTokenFilterConfiguration.getInstance().setIssuers(List.of(issuer));

        jenkinsRule.jenkins.setSecurityRealm(new SamlLikeSecurityRealm());
        jenkinsRule.jenkins.setAuthorizationStrategy(
                new MockAuthorizationStrategy().grant(Jenkins.READ).everywhere().to(GROUP));
    }

    /**
     * Records the groups of a user as the login of a security realm does.
     */
    private static void recordLogin(String username, String group) throws IOException {
        User user = User.getById(username, true);
        LastGrantedAuthoritiesProperty property = new LastGrantedAuthoritiesProperty();
        user.addProperty(property);
        property.update(UsernamePasswordAuthenticationToken.authenticated(
                username, null, List.of(new SimpleGrantedAuthority(group))));
    }

    private static String accessToken(String email, Object groups) throws JOSEException {
        Date now = new Date();
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .claim("scope", "jobs.read")
                .audience(AUDIENCE)
                .subject("1234567890")
                .claim("azp", AUDIENCE)
                .claim("email", email)
                .claim("email_verified", true)
                .claim("hd", "example.com")
                .claim("name", "Test User")
                .issueTime(now)
                .expirationTime(new Date(now.getTime() + 3_600_000));
        if (groups != null) {
            claims.claim("groups", groups);
        }
        return TestIssuer.sign(signingKey, claims.build());
    }

    private static HttpResponse<String> get(JenkinsRule jenkinsRule, String path, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(jenkinsRule.getURL() + path))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        return HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .build()
                .send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static JSONObject whoAmI(JenkinsRule jenkinsRule, String token) throws Exception {
        HttpResponse<String> response = get(jenkinsRule, "whoAmI/api/json", token);
        assertEquals(200, response.statusCode(), response.body());
        return JSONObject.fromObject(response.body());
    }

    private static List<String> authorities(JSONObject whoAmI) {
        JSONArray authorities = whoAmI.getJSONArray("authorities");
        return authorities.stream().map(Object::toString).toList();
    }

    /**
     * A security realm like the SAML one: users log in through the browser only, and the realm cannot look them up.
     */
    public static class SamlLikeSecurityRealm extends SecurityRealm {

        @Override
        public SecurityComponents createSecurityComponents() {
            AuthenticationManager manager = authentication -> {
                throw new BadCredentialsException("Log in through the browser");
            };
            return new SecurityComponents(manager, username -> {
                throw new UserMayOrMayNotExistException2(username);
            });
        }

        @TestExtension
        public static class DescriptorImpl extends Descriptor<SecurityRealm> {}
    }

    /**
     * A security realm that can look up one user, and gives that user a fixed account status and groups.
     */
    public static class LookupSecurityRealm extends SecurityRealm {

        private final UserDetails details;

        LookupSecurityRealm(UserDetails details) {
            this.details = details;
        }

        @Override
        public SecurityComponents createSecurityComponents() {
            AuthenticationManager manager = authentication -> {
                throw new BadCredentialsException("Log in through the browser");
            };
            return new SecurityComponents(manager, username -> {
                if (details.getUsername().equals(username)) {
                    return details;
                }
                throw new UsernameNotFoundException(username);
            });
        }

        @TestExtension
        public static class DescriptorImpl extends Descriptor<SecurityRealm> {}
    }
}
