package io.jenkins.plugins.jwt.auth.filter;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.Describable;
import hudson.model.Descriptor;
import hudson.util.FormValidation;
import java.io.IOException;
import java.text.ParseException;
import java.util.Arrays;
import jenkins.model.Jenkins;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;
import org.springframework.util.AntPathMatcher;

/**
 * Represents a single JWT issuer configuration with its JWKS URL, allowed audience, and protected paths.
 */
public class Issuer implements Describable<Issuer> {

    private static final AntPathMatcher ANT_MATCHER = new AntPathMatcher();
    private static final String PATH_SEPARATOR = ",";

    public static final String DEFAULT_USERNAME_CLAIM = "sub";
    public static final String DEFAULT_NAME_CLAIM = "name";
    public static final String DEFAULT_EMAIL_CLAIM = "email";
    public static final String DEFAULT_GROUPS_CLAIM = "groups";

    private transient SigningKeys signingKeys;
    private String jwksUrl;
    private String expectedIssuer;
    private String signingAlgorithm;
    private String accessTokenMarker;
    private String allowedMethods;
    private String requiredScopes;
    private String scopeClaim;
    private String allowedGroups;
    private boolean requireBearer;
    private String allowedAudience;
    private String protectedPaths;
    private String usernameClaim;
    // Still accepted for older JCasC configurations. JWT login no longer edits user profiles.
    private String nameClaim;
    private String emailClaim;
    private String groupsClaim;
    private boolean groupsFromSecurityRealm;

    @DataBoundConstructor
    public Issuer() {}

    Issuer(String jwksUrl, String allowedAudience, String protectedPaths) {
        this.jwksUrl = jwksUrl;
        this.allowedAudience = allowedAudience;
        this.protectedPaths = protectedPaths;
    }

    public synchronized String getJwksUrl() {
        return jwksUrl;
    }

    @DataBoundSetter
    public synchronized void setJwksUrl(String jwksUrl) {
        signingKeys = null;
        this.jwksUrl = jwksUrl;
    }

    synchronized JWK verificationKey(String kid) {
        if (signingKeys == null) {
            signingKeys = new SigningKeys(this::loadKeys, System::nanoTime);
        }
        return signingKeys.find(jwksUrl, kid);
    }

    JWKSet loadKeys(String url) throws IOException, ParseException {
        return JWKSet.parse(JwksEndpoint.fetch(url));
    }

    public String getExpectedIssuer() {
        return expectedIssuer;
    }

    @DataBoundSetter
    public void setExpectedIssuer(String expectedIssuer) {
        this.expectedIssuer = expectedIssuer;
    }

    public String getSigningAlgorithm() {
        return signingAlgorithm == null ? "RS256" : signingAlgorithm;
    }

    @DataBoundSetter
    public void setSigningAlgorithm(String signingAlgorithm) {
        this.signingAlgorithm = signingAlgorithm;
    }

    public String getAccessTokenMarker() {
        return accessTokenMarker;
    }

    @DataBoundSetter
    public void setAccessTokenMarker(String accessTokenMarker) {
        this.accessTokenMarker = accessTokenMarker;
    }

    public String getAllowedMethods() {
        return allowedMethods == null ? "GET" : allowedMethods;
    }

    @DataBoundSetter
    public void setAllowedMethods(String allowedMethods) {
        this.allowedMethods = allowedMethods;
    }

    public String getRequiredScopes() {
        return requiredScopes;
    }

    @DataBoundSetter
    public void setRequiredScopes(String requiredScopes) {
        this.requiredScopes = requiredScopes;
    }

    public String getScopeClaim() {
        return scopeClaim == null ? "scope" : scopeClaim;
    }

    @DataBoundSetter
    public void setScopeClaim(String scopeClaim) {
        this.scopeClaim = scopeClaim;
    }

    public String getAllowedGroups() {
        return allowedGroups;
    }

    @DataBoundSetter
    public void setAllowedGroups(String allowedGroups) {
        this.allowedGroups = allowedGroups;
    }

    public boolean isRequireBearer() {
        return requireBearer;
    }

    @DataBoundSetter
    public void setRequireBearer(boolean requireBearer) {
        this.requireBearer = requireBearer;
    }

    public String getAllowedAudience() {
        return allowedAudience;
    }

    @DataBoundSetter
    public void setAllowedAudience(String allowedAudience) {
        this.allowedAudience = allowedAudience;
    }

    public String getProtectedPaths() {
        return protectedPaths;
    }

    @DataBoundSetter
    public void setProtectedPaths(String protectedPaths) {
        this.protectedPaths = protectedPaths;
    }

    public String getUsernameClaim() {
        return usernameClaim;
    }

    @DataBoundSetter
    public void setUsernameClaim(String usernameClaim) {
        this.usernameClaim = usernameClaim;
    }

    public String getEffectiveUsernameClaim() {
        return (usernameClaim != null && !usernameClaim.trim().isEmpty()) ? usernameClaim : DEFAULT_USERNAME_CLAIM;
    }

    public String getNameClaim() {
        return nameClaim;
    }

    @DataBoundSetter
    public void setNameClaim(String nameClaim) {
        this.nameClaim = nameClaim;
    }

    public String getEffectiveNameClaim() {
        return (nameClaim != null && !nameClaim.trim().isEmpty()) ? nameClaim : DEFAULT_NAME_CLAIM;
    }

    public String getEmailClaim() {
        return emailClaim;
    }

    @DataBoundSetter
    public void setEmailClaim(String emailClaim) {
        this.emailClaim = emailClaim;
    }

    public String getEffectiveEmailClaim() {
        return (emailClaim != null && !emailClaim.trim().isEmpty()) ? emailClaim : DEFAULT_EMAIL_CLAIM;
    }

    public String getGroupsClaim() {
        return groupsClaim;
    }

    @DataBoundSetter
    public void setGroupsClaim(String groupsClaim) {
        this.groupsClaim = groupsClaim;
    }

    public String getEffectiveGroupsClaim() {
        return (groupsClaim != null && !groupsClaim.trim().isEmpty()) ? groupsClaim : DEFAULT_GROUPS_CLAIM;
    }

    public boolean isGroupsFromSecurityRealm() {
        return groupsFromSecurityRealm;
    }

    /**
     * Require a live security realm lookup instead of group claims. Cached login groups are never reused.
     * @param groupsFromSecurityRealm True to take the groups from the security realm
     */
    @DataBoundSetter
    public void setGroupsFromSecurityRealm(boolean groupsFromSecurityRealm) {
        this.groupsFromSecurityRealm = groupsFromSecurityRealm;
    }

    /**
     * Return if the request URI matches any of the protected path patterns for this issuer.
     * @param requestURI The request URI
     * @return True if the URI matches any protected path pattern, false otherwise
     */
    public boolean matchesPath(String requestURI) {
        return matchesPath(protectedPaths, requestURI);
    }

    static boolean matchesPath(String patterns, String path) {
        return patterns != null
                && path != null
                && Arrays.stream(patterns.split(PATH_SEPARATOR))
                        .map(String::strip)
                        .filter(pattern -> pattern.startsWith("/"))
                        .anyMatch(pattern -> ANT_MATCHER.match(pattern, path));
    }

    static FormValidation testPath(String patterns, String path) {
        return matchesPath(patterns, path)
                ? FormValidation.ok("The request path matches.")
                : FormValidation.error("The request path does not match.");
    }

    @Extension
    public static class DescriptorImpl extends Descriptor<Issuer> {

        @NonNull
        @Override
        public String getDisplayName() {
            return "JWT Issuer";
        }

        @POST
        @SuppressWarnings("unused")
        public FormValidation doTestPath(@QueryParameter String protectedPaths, @QueryParameter String testPath) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return Issuer.testPath(protectedPaths, testPath);
        }

        @POST
        @SuppressWarnings("unused")
        public FormValidation doCheckProtectedPaths(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.trim().isEmpty()) {
                return FormValidation.error("Protected path cannot be empty.");
            }
            String[] parts = value.split(PATH_SEPARATOR, -1);
            for (String part : parts) {
                if (part.isBlank()) {
                    return FormValidation.error("Protected path cannot be empty.");
                }
                if (!part.trim().startsWith("/")) {
                    return FormValidation.error("Each path or pattern must start with a slash.");
                }
            }
            return FormValidation.ok();
        }

        @POST
        @SuppressWarnings("unused")
        public FormValidation doCheckJwksUrl(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return JwksEndpoint.isValid(value)
                    ? FormValidation.ok()
                    : FormValidation.error("An HTTPS key set URL without credentials or a fragment is required.");
        }

        @POST
        public FormValidation doCheckAllowedAudience(@QueryParameter String value) {
            return required(value, "Allowed audience");
        }

        @POST
        public FormValidation doCheckExpectedIssuer(@QueryParameter String value) {
            return required(value, "Expected issuer");
        }

        @POST
        public FormValidation doCheckRequiredScopes(@QueryParameter String value) {
            return required(value, "Required scopes");
        }

        private static FormValidation required(String value, String field) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return TokenPolicy.nonBlank(value) ? FormValidation.ok() : FormValidation.error(field + " is required.");
        }

        @POST
        public FormValidation doCheckAllowedMethods(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return TokenPolicy.validMethods(value)
                    ? FormValidation.ok()
                    : FormValidation.error("Invalid HTTP methods.");
        }

        @POST
        public FormValidation doCheckSigningAlgorithm(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return value != null && SigningKeys.ALGORITHMS.contains(value)
                    ? FormValidation.ok()
                    : FormValidation.error("Choose a supported asymmetric signing algorithm.");
        }

        @POST
        public FormValidation doCheckAccessTokenMarker(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return TokenPolicy.validMarker(value)
                    ? FormValidation.ok()
                    : FormValidation.error("Use claim=value or leave empty for at+jwt.");
        }
    }
}
