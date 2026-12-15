package io.jenkins.plugins.jwt.auth.filter;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import hudson.model.User;
import hudson.security.SecurityRealm;
import hudson.security.UserMayOrMayNotExistException2;
import java.text.ParseException;
import java.time.Instant;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import jenkins.model.Jenkins;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/** Select exactly one policy before verifying the signature, resolving the account or granting authorities. */
final class JwtAuthenticator {
    private JwtAuthenticator() {}

    record Identity(String username, String issuer, String client, String actor) {}

    record Decision(JwtBearerTokenAuthentication authentication, Identity identity, String reason) {
        static Decision denied(String reason) {
            return new Decision(null, null, reason);
        }
    }

    static Decision authenticate(String token, String method, List<Issuer> matchingPath) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            List<Issuer> candidates = matchingPath.stream()
                    .filter(i -> TokenPolicy.matchesIssuer(
                            i.getExpectedIssuer(), i.getAllowedAudience(), claims.getIssuer(), claims.getAudience()))
                    .filter(i -> TokenPolicy.acceptsMethod(i.getAllowedMethods(), method))
                    .toList();
            if (candidates.size() != 1) {
                return Decision.denied("no_unique_policy");
            }

            Issuer issuer = candidates.get(0);
            JWSHeader header = jwt.getHeader();
            String algorithm = issuer.getSigningAlgorithm();
            if (!SigningKeys.ALGORITHMS.contains(algorithm)
                    || !algorithm.equals(header.getAlgorithm().getName())
                    || !TokenPolicy.identifier(header.getKeyID())
                    || !TokenPolicy.identifier(claims.getSubject())
                    || !TokenPolicy.accessToken(
                            header.getType() == null ? null : header.getType().toString(),
                            issuer.getAccessTokenMarker(),
                            claims.getClaims())) {
                return Decision.denied("invalid_profile");
            }
            JWSVerifier verifier = SigningKeys.verifier(issuer.verificationKey(header.getKeyID()), algorithm);
            if (verifier == null || !jwt.verify(verifier)) {
                return Decision.denied("invalid_signature");
            }
            if (!TokenPolicy.validTimes(
                    claims.getIssueTime(), claims.getNotBeforeTime(), claims.getExpirationTime(), Instant.now())) {
                return Decision.denied("invalid_time");
            }
            String client = claims.getStringClaim("client_id");
            if (client == null) {
                client = claims.getStringClaim("azp");
            }
            String username = claims.getStringClaim(issuer.getEffectiveUsernameClaim());
            if (!TokenPolicy.validUsername(username)) {
                return Decision.denied("invalid_principal");
            }
            String actor = claims.getClaim("act") instanceof Map<?, ?> act && act.get("sub") instanceof String sub
                    ? sub
                    : null;
            Identity identity = new Identity(username, issuer.getExpectedIssuer(), client, actor);
            if (!TokenPolicy.hasScopes(issuer.getRequiredScopes(), claims.getClaim(issuer.getScopeClaim()))) {
                return new Decision(null, identity, "insufficient_scope");
            }
            Collection<GrantedAuthority> authorities = authorities(username, issuer, claims);
            if (authorities == null) {
                return new Decision(null, identity, "account_rejected");
            }
            return new Decision(new JwtBearerTokenAuthentication(username, authorities), identity, null);
        } catch (ParseException | JOSEException | RuntimeException e) {
            // Library exceptions can contain untrusted input. Do not log credentials or decoded claims.
            return Decision.denied("validation_failed");
        }
    }

    private static Set<GrantedAuthority> authorities(String username, Issuer issuer, JWTClaimsSet claims) {
        User user = User.getById(username, false);
        if (user == null || !username.equals(user.getId())) {
            return null;
        }

        UserDetails details;
        try {
            // User.getUserDetailsForImpersonation2 can substitute groups from the last interactive login.
            details = Jenkins.get().getSecurityRealm().loadUserByUsername2(username);
            if (!details.getUsername().equals(username)
                    || !details.isEnabled()
                    || !details.isAccountNonLocked()
                    || !details.isAccountNonExpired()
                    || !details.isCredentialsNonExpired()) {
                return null;
            }
        } catch (UserMayOrMayNotExistException2 e) {
            // Browser-only realms cannot look up users. Only the signed group policy may be used here.
            if (issuer.isGroupsFromSecurityRealm()) {
                return null;
            }
            details = null;
        } catch (UsernameNotFoundException e) {
            return null;
        }

        Collection<?> groups;
        if (details != null && issuer.isGroupsFromSecurityRealm()) {
            groups = details.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .toList();
        } else {
            Object value = claims.getClaim(issuer.getEffectiveGroupsClaim());
            if (value instanceof Collection<?> list) {
                groups = list;
            } else {
                groups = value == null ? List.of() : List.of(value);
            }
        }

        Set<String> allowed = TokenPolicy.csv(issuer.getAllowedGroups());
        Set<GrantedAuthority> result = new HashSet<>();
        for (Object group : groups) {
            if (!(group instanceof String name) || !TokenPolicy.identifier(name)) {
                return null;
            }
            if (allowed.contains(name)) {
                result.add(new SimpleGrantedAuthority(name));
            }
        }
        result.add(SecurityRealm.AUTHENTICATED_AUTHORITY2);
        return result;
    }
}
