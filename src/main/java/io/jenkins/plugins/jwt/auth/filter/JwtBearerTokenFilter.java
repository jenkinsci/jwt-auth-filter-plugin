package io.jenkins.plugins.jwt.auth.filter;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import hudson.Extension;
import hudson.model.User;
import hudson.security.SecurityRealm;
import hudson.tasks.Mailer;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URL;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Duration;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import jenkins.security.SecurityListener;
import jenkins.util.HttpServletFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/**
 * The request filter that validate JWT given as Bearer token
 */
@Extension(ordinal = 200)
public class JwtBearerTokenFilter implements HttpServletFilter {

    /**
     * Logger
     */
    private static final Logger LOG = LoggerFactory.getLogger(JwtBearerTokenFilter.class);

    public static final String BEARER_PREFIX = "Bearer ";
    private static final String VALIDATION = JwtBearerTokenFilter.class.getName() + ".validation";
    private static final long DEFAULT_CLOCK_SKEW_SECONDS = 60;

    // JWKS Cache configuration
    private static final Duration JWKS_CACHE_EXPIRATION = Duration.ofMinutes(5);
    private static final Cache<String, JWKSet> JWKS_CACHE =
            Caffeine.newBuilder().expireAfterWrite(JWKS_CACHE_EXPIRATION).build();

    // Only the scheme is case-insensitive. An empty Bearer credential is still an authentication attempt.
    static String bearerToken(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if ("Bearer".equalsIgnoreCase(header)) {
            return "";
        }
        if (header == null || !header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            return null;
        }
        int start = BEARER_PREFIX.length();
        while (start < header.length() && header.charAt(start) == ' ') {
            start++;
        }
        return header.substring(start);
    }

    record Validation(Authentication authentication, boolean strict) {}

    // CrumbFilter runs before the plugin filters. Reuse its decision so a POST cannot fall back
    // to session authentication after skipping the crumb, or run user lookup and updates twice.
    Validation validate(HttpServletRequest request, JwtBearerTokenFilterConfiguration config, String token) {
        if (request.getAttribute(VALIDATION) instanceof Validation validation) {
            return validation;
        }
        List<Issuer> matchingIssuers = config.getIssuers().stream()
                .filter(issuer -> issuer.matchesPath(request.getRequestURI()))
                .toList();
        if (matchingIssuers.isEmpty()) {
            return new Validation(null, false);
        }
        var validation = new Validation(
                validateJwtToken(token, matchingIssuers),
                matchingIssuers.stream().anyMatch(Issuer::isRequireBearerAccessToken));
        request.setAttribute(VALIDATION, validation);
        return validation;
    }

    static boolean authenticated(HttpServletRequest request, Authentication auth) {
        return request.getAttribute(VALIDATION) instanceof Validation validation
                && auth != null
                && validation.authentication() == auth
                && auth.isAuthenticated();
    }

    @Override
    public boolean handle(HttpServletRequest httpRequest, HttpServletResponse httpResponse)
            throws IOException, ServletException {
        String requestURI = httpRequest.getRequestURI();
        JwtBearerTokenFilterConfiguration config = JwtBearerTokenFilterConfiguration.getInstance();
        String token = bearerToken(httpRequest);
        if (token == null) {
            return false;
        }
        Validation validation = validate(httpRequest, config, token);
        Authentication authentication = validation.authentication();
        if (authentication != null) {
            SecurityContextHolder.getContext().setAuthentication(authentication);
            LOG.info("JWT Bearer token authenticated user '{}' for path '{}'", authentication.getName(), requestURI);
            return false; // Continue filter chain
        }

        if (validation.strict() && !config.isProtectedResource(requestURI, httpRequest.getContextPath())) {
            httpResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            httpResponse.setHeader("WWW-Authenticate", "Bearer error=\"invalid_token\"");
            httpResponse.setContentType("application/json;charset=UTF-8");
            httpResponse.getWriter().write("{\"error\":\"invalid_token\"}");
            return true;
        }
        // Metadata-backed paths get their challenge from ProtectedResourceChallengeFilter.
        return false;
    }

    /**
     * Verifies the signature of a signed JWT using JWKS from the specified issuer.
     */
    public static boolean verifyJwtSignature(SignedJWT signedJWT, Issuer issuer) {
        try {
            JWSHeader header = signedJWT.getHeader();
            String keyId = header.getKeyID();

            // Get the JWK
            JWK jwk = getJwkForVerification(keyId, issuer);
            if (jwk == null) {
                LOG.debug("No JWK found for key ID: {} from issuer: {}", keyId, issuer.getJwksUrl());
                return false;
            }

            // Reject expired token
            JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
            Date expirationTime = claimsSet.getExpirationTime();
            if (expirationTime != null && expirationTime.before(new Date())) {
                LOG.warn("JWT token has expired: {}", expirationTime);
                return false;
            }

            // Validate issued at time (with clock skew tolerance)
            Date issuedAt = claimsSet.getIssueTime();
            if (issuedAt != null) {
                long clockSkewMillis = DEFAULT_CLOCK_SKEW_SECONDS * 1000;
                Date now = new Date();
                if (issuedAt.getTime() > now.getTime() + clockSkewMillis) {
                    LOG.warn(
                            "JWT token issued in the future (allowed clock skew: {}s): {}",
                            DEFAULT_CLOCK_SKEW_SECONDS,
                            issuedAt);
                    return false;
                }
            }

            // Verify signature
            JWSVerifier verifier = createVerifier(jwk);
            return signedJWT.verify(verifier);

        } catch (Exception e) {
            LOG.warn("JWT signature verification error for issuer: " + issuer.getJwksUrl(), e);
            return false;
        }
    }

    /**
     * Gets the appropriate JWK for verification from JWKS of the specified issuer.
     */
    private static JWK getJwkForVerification(String keyId, Issuer issuer) {
        try {
            String jwksUrl = issuer.getJwksUrl();

            if (jwksUrl == null || jwksUrl.trim().isEmpty()) {
                LOG.warn("JWKS URL not configured for issuer. Please configure it in Jenkins Global Configuration.");
                return null;
            }

            JWKSet jwkSet = getJwks(jwksUrl);
            if (jwkSet == null) {
                LOG.warn("Failed to fetch JWKS from: {}", jwksUrl);
                return null;
            }
            LOG.debug(
                    "JWKS fetched successfully from {}, contains {} keys",
                    jwksUrl,
                    jwkSet.getKeys().size());

            // Find key by ID or use first available key
            JWK jwk = null;
            if (keyId != null) {
                LOG.debug("Looking for key with ID: {}", keyId);
                jwk = jwkSet.getKeyByKeyId(keyId);
                if (jwk != null) {
                    LOG.debug("Found key with matching ID: {}", keyId);
                } else {
                    LOG.debug("No key found with ID: {}", keyId);
                }
            }

            if (jwk == null && !jwkSet.getKeys().isEmpty()) {
                // If no key ID specified or key not found, try the first key
                jwk = jwkSet.getKeys().get(0);
                LOG.debug("Using first available JWK for verification");
            }

            return jwk;

        } catch (Exception e) {
            LOG.warn("Failed to get JWK for verification from issuer: " + issuer.getJwksUrl(), e);
            return null;
        }
    }

    /**
     * Gets the JWK set with caching support (5-minute TTL)
     */
    private static JWKSet getJwks(String url) {
        try {
            LOG.debug("Getting JWKS from cache or fetching from: {}", url);
            return JWKS_CACHE.get(url, jwksUrl -> {
                try {
                    LOG.info("Cache miss - fetching JWKS from: {}", jwksUrl);
                    JWKSet jwkSet = JWKSet.load(new URL(jwksUrl));
                    if (jwkSet != null && !jwkSet.getKeys().isEmpty()) {
                        return jwkSet;
                    }
                    LOG.warn("JWKS endpoint returned empty key set: {}", jwksUrl);
                    return null;
                } catch (IOException | ParseException e) {
                    LOG.warn("Failed to fetch JWKS from: {}", jwksUrl, e);
                    return null;
                }
            });
        } catch (Exception e) {
            LOG.warn("Error accessing JWKS cache for URL: {}", url, e);
            return null;
        }
    }

    /**
     * Creates appropriate JWS verifier based on key type and algorithm.
     */
    private static JWSVerifier createVerifier(JWK jwk) throws JOSEException {
        if (jwk instanceof RSAKey rsaKey) {
            RSAPublicKey publicKey = rsaKey.toRSAPublicKey();
            return new RSASSAVerifier(publicKey);
        } else if (jwk instanceof ECKey ecKey) {
            ECPublicKey publicKey = ecKey.toECPublicKey();
            return new ECDSAVerifier(publicKey);

        } else if (jwk instanceof OctetSequenceKey hsKey) {
            byte[] secretKey = hsKey.toByteArray();
            return new MACVerifier(secretKey);

        } else {
            LOG.debug("Unsupported JWK type: {}", jwk.getClass().getName());
            throw new IllegalArgumentException(
                    "Unsupported JWK type: " + jwk.getClass().getName());
        }
    }

    /**
     * Validates JWT token and returns Authentication object if valid.
     * Tries each issuer that matches the request path until one validates successfully.
     */
    private Authentication validateJwtToken(String tokenString, List<Issuer> matchingIssuers) {
        try {
            // Parse JWT token once
            SignedJWT signedJWT = SignedJWT.parse(tokenString);
            JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
            LOG.debug(
                    "JWT parsed successfully. Subject: {}, Issuer: {}", claimsSet.getSubject(), claimsSet.getIssuer());

            // Try each matching issuer until one validates successfully
            for (Issuer issuer : matchingIssuers) {
                LOG.debug(
                        "Trying issuer with JWKS URL: {} and audience: {}",
                        issuer.getJwksUrl(),
                        issuer.getAllowedAudience());

                // Validate claims (expiration, audience, issuer) for this issuer
                if (!validateTokenClaims(claimsSet, issuer)) {
                    LOG.warn("JWT token claims validation failed for issuer: {}", issuer.getJwksUrl());
                    continue; // Try next issuer
                }

                if (!verifyJwtSignature(signedJWT, issuer)) {
                    continue;
                }

                // This issuer validated successfully
                LOG.info("JWT token validated successfully with issuer: {}", issuer.getJwksUrl());

                // Extract user information
                String username = extractUsername(claimsSet, issuer);
                if (username == null || username.isEmpty()) {
                    LOG.warn("Unable to extract username from JWT token");
                    continue; // Try next issuer
                }
                Collection<GrantedAuthority> authorities;
                if (issuer.isGroupsFromSecurityRealm()) {
                    authorities = authoritiesFromSecurityRealm(username);
                    if (authorities == null) {
                        continue; // Try next issuer
                    }
                } else {
                    String name = extractName(claimsSet, issuer);
                    String email = extractEmail(claimsSet, issuer);

                    // Extract authorities/groups
                    authorities = extractAuthorities(claimsSet, issuer);
                    if (authorities == null) {
                        continue; // Try next issuer
                    }

                    // Create or update Jenkins user
                    ensureUserExists(username, name, email);
                }
                LOG.debug("Extracted username: {} with {} authorities", username, authorities.size());

                LOG.debug(
                        "JWT validation completed successfully for user: {} with issuer: {}",
                        username,
                        issuer.getJwksUrl());
                return new JwtBearerTokenAuthentication(username, authorities);
            }

            LOG.debug("JWT token validation failed for all matching issuers");
            return null;

        } catch (ParseException e) {
            LOG.warn("Failed to parse JWT token", e);
            return null;
        } catch (Exception e) {
            LOG.warn("JWT token validation error", e);
            return null;
        }
    }

    /**
     * Validates JWT token claims (audience, etc.) for the specified issuer.
     */
    private boolean validateTokenClaims(JWTClaimsSet claimsSet, Issuer issuer) {
        try {

            String expectedIssuer = issuer.getExpectedIssuer();
            boolean hasIssuer = expectedIssuer != null && !expectedIssuer.isBlank();
            if (hasIssuer && !expectedIssuer.equals(claimsSet.getIssuer())) {
                return false;
            }

            String expectedAudience = issuer.getAllowedAudience();
            if (issuer.isRequireBearerAccessToken()) {
                Date now = new Date();
                Date expiry = claimsSet.getExpirationTime();
                Date notBefore = claimsSet.getNotBeforeTime();
                String subject = claimsSet.getSubject();
                if (!hasIssuer
                        || expectedAudience == null
                        || expectedAudience.isBlank()
                        || !"Bearer".equals(claimsSet.getStringClaim("typ"))
                        || subject == null
                        || subject.isBlank()
                        || expiry == null
                        || !expiry.after(now)
                        || (notBefore != null && notBefore.after(now))) {
                    return false;
                }
            }

            if (expectedAudience == null || expectedAudience.trim().isEmpty()) {
                LOG.warn(
                        "Allowed audience not configured for issuer: {}. Audience validation will be skipped. Configure an audience in Jenkins Global Configuration to restrict tokens to this resource server.",
                        issuer.getJwksUrl());
                return true;
            }

            List<String> audiences = claimsSet.getAudience();
            if (audiences == null || !audiences.contains(expectedAudience)) {
                LOG.warn(
                        "JWT token audience validation failed for issuer: {} - Expected: {}, Found: {}",
                        issuer.getJwksUrl(),
                        expectedAudience,
                        audiences);
                return false;
            }
            return true;

        } catch (Exception e) {
            LOG.warn("JWT claims validation failed with exception for issuer: " + issuer.getJwksUrl(), e);
            return false;
        }
    }

    /**
     * Extracts username from JWT claims using configured claim name.
     */
    private String extractUsername(JWTClaimsSet claimsSet, Issuer issuer) {
        try {
            Object username = claimsSet.getClaim(issuer.getEffectiveUsernameClaim());
            return username != null ? username.toString() : null;
        } catch (Exception e) {
            LOG.debug("Failed to extract {} from JWT", issuer.getEffectiveUsernameClaim(), e);
            return null;
        }
    }

    /**
     * Extracts email from JWT claims using configured claim name.
     */
    private String extractEmail(JWTClaimsSet claimsSet, Issuer issuer) {
        try {
            Object email = claimsSet.getClaim(issuer.getEffectiveEmailClaim());
            return email != null ? email.toString() : null;
        } catch (Exception e) {
            LOG.debug("Failed to extract {} from JWT", issuer.getEffectiveEmailClaim(), e);
            return null;
        }
    }

    /**
     * Extracts name from JWT claims using configured claim name.
     */
    private String extractName(JWTClaimsSet claimsSet, Issuer issuer) {
        try {
            Object nameValue = claimsSet.getClaim(issuer.getEffectiveNameClaim());
            return nameValue != null ? nameValue.toString() : null;
        } catch (Exception e) {
            LOG.debug("Failed to extract {} from JWT", issuer.getEffectiveNameClaim(), e);
            return null;
        }
    }

    /**
     * Extracts authorities/groups from JWT claims using configured claim name.
     *
     * <p>The groups claim can be missing, a string (one group) or a list of strings. A token without the claim gets
     * only the {@code authenticated} authority.
     *
     * @return the authorities, or null if the groups claim has an other type
     */
    private Collection<GrantedAuthority> extractAuthorities(JWTClaimsSet claimsSet, Issuer issuer) {
        String claimName = issuer.getEffectiveGroupsClaim();
        Object groupsClaim = claimsSet.getClaim(claimName);
        Set<GrantedAuthority> authorities = new HashSet<>();
        if (groupsClaim instanceof String group) {
            authorities.add(new SimpleGrantedAuthority(group));
        } else if (groupsClaim instanceof Collection<?> groups) {
            for (Object group : groups) {
                if (!(group instanceof String name)) {
                    LOG.warn("Ignoring JWT token: the groups claim '{}' has an item that is not a string", claimName);
                    return null;
                }
                authorities.add(new SimpleGrantedAuthority(name));
            }
        } else if (groupsClaim != null) {
            LOG.warn(
                    "Ignoring JWT token: the groups claim '{}' is a {}, not a string or a list of strings",
                    claimName,
                    groupsClaim.getClass().getSimpleName());
            return null;
        }
        // A token without a groups claim still identifies an authenticated user
        authorities.add(SecurityRealm.AUTHENTICATED_AUTHORITY2);
        return authorities;
    }

    /**
     * Gets the authorities of an existing user from the security realm, in the same way as Jenkins core does for an
     * API token. For a security realm that cannot look up users (such as SAML), this falls back to the groups that
     * Jenkins recorded at the last login of the user.
     *
     * @return the authorities, or null if the user is not known or cannot log in
     */
    private Collection<GrantedAuthority> authoritiesFromSecurityRealm(String username) {
        User user = User.getById(username, false);
        if (user == null) {
            LOG.warn("Ignoring JWT token: user '{}' is not known to Jenkins", username);
            return null;
        }
        UserDetails details;
        try {
            details = user.getUserDetailsForImpersonation2();
        } catch (UsernameNotFoundException e) {
            LOG.warn("Ignoring JWT token: the security realm does not know user '{}'", username);
            LOG.debug("The security realm cannot load user '{}'", username, e);
            return null;
        }
        if (!details.isEnabled() || !details.isAccountNonLocked() || !details.isAccountNonExpired()) {
            LOG.warn("Ignoring JWT token: user '{}' is disabled, locked or expired", username);
            return null;
        }
        SecurityListener.fireAuthenticated2(details);

        Set<GrantedAuthority> authorities = new HashSet<>(details.getAuthorities());
        authorities.add(SecurityRealm.AUTHENTICATED_AUTHORITY2);
        return authorities;
    }

    /**
     * Ensures the user exists in Jenkins user database.
     */
    private void ensureUserExists(String username, String name, String email) {
        try {
            User user = User.getById(username, true);
            if (user != null) {
                updateUserProperties(user, name, email);
            }
        } catch (Exception e) {
            LOG.debug("Failed to create/update user: {}", username, e);
        }
    }

    /**
     * Updates user properties from JWT claims.
     */
    private void updateUserProperties(User user, String name, String email) {
        try {
            if (email != null && !email.trim().isEmpty()) {
                user.addProperty(new Mailer.UserProperty(email));
            }
            if (name != null && !name.trim().isEmpty()) {
                user.setFullName(name);
            }
            user.save();
        } catch (Exception e) {
            LOG.debug("Failed to update user properties", e);
        }
    }
}
