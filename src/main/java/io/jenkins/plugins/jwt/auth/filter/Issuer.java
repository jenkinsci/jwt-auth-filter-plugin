package io.jenkins.plugins.jwt.auth.filter;

import com.nimbusds.jose.jwk.JWKSet;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.model.Describable;
import hudson.model.Descriptor;
import hudson.util.FormValidation;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URL;
import java.text.ParseException;
import java.util.Arrays;
import jenkins.model.Jenkins;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.AntPathMatcher;

/**
 * Represents a single JWT issuer configuration with its JWKS URL, allowed audience, and protected paths.
 */
public class Issuer implements Describable<Issuer> {

    /**
     * Logger
     */
    private static final Logger LOG = LoggerFactory.getLogger(Issuer.class);

    private static final AntPathMatcher ANT_MATCHER = new AntPathMatcher();
    private static final String PATH_SEPARATOR = ",";

    public static final String DEFAULT_USERNAME_CLAIM = "preferred_username";
    public static final String DEFAULT_NAME_CLAIM = "name";
    public static final String DEFAULT_EMAIL_CLAIM = "email";
    public static final String DEFAULT_GROUPS_CLAIM = "groups";

    private String jwksUrl;
    private String allowedAudience;
    private String expectedIssuer;
    private boolean requireBearerAccessToken;
    private String protectedPaths;
    private String usernameClaim;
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

    public String getJwksUrl() {
        return jwksUrl;
    }

    @DataBoundSetter
    public void setJwksUrl(String jwksUrl) {
        this.jwksUrl = jwksUrl;
    }

    public String getAllowedAudience() {
        return allowedAudience;
    }

    @DataBoundSetter
    public void setAllowedAudience(String allowedAudience) {
        this.allowedAudience = allowedAudience;
    }

    public String getExpectedIssuer() {
        return expectedIssuer;
    }

    @DataBoundSetter
    public void setExpectedIssuer(String expectedIssuer) {
        this.expectedIssuer = expectedIssuer;
    }

    public boolean isRequireBearerAccessToken() {
        return requireBearerAccessToken;
    }

    @DataBoundSetter
    public void setRequireBearerAccessToken(boolean requireBearerAccessToken) {
        this.requireBearerAccessToken = requireBearerAccessToken;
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
     * When true, the groups of the user come from the security realm, as for an API token, and the groups claim
     * of the token is ignored. The token then only proves the identity of the user.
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
        if (protectedPaths == null) {
            return false;
        }
        return Arrays.stream(protectedPaths.split(PATH_SEPARATOR)).anyMatch(pattern -> {
            boolean result = ANT_MATCHER.match(pattern.trim(), requestURI.trim());
            LOG.trace("Matching pattern: '{}' with '{}' with result '{}'", pattern, requestURI, result);
            return result;
        });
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
            LOG.trace("Testing path '{}' against protected paths pattern '{}'", testPath, protectedPaths);
            if (protectedPaths == null) {
                return FormValidation.error("Protected path cannot be empty.");
            }
            boolean matches = Arrays.stream(protectedPaths.split(PATH_SEPARATOR))
                    .anyMatch(pattern -> ANT_MATCHER.match(pattern.trim(), testPath.trim()));
            if (matches) {
                return FormValidation.ok("The test path matches at least one of the protected paths pattern.");
            }
            return FormValidation.error("The test path does NOT match any of the protected paths pattern.");
        }

        @POST
        @SuppressWarnings("unused")
        public FormValidation doCheckProtectedPaths(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.trim().isEmpty()) {
                return FormValidation.error("Protected path cannot be empty.");
            }
            String[] parts = value.split(PATH_SEPARATOR);
            for (String part : parts) {
                if (part == null || part.trim().isEmpty()) {
                    return FormValidation.error("Protected path cannot be empty.");
                }
                if (!ANT_MATCHER.isPattern(part.trim())) {
                    return FormValidation.error(
                            "Invalid Ant-style pattern: '" + part.trim() + "'. Please provide a valid pattern.");
                }
            }
            return FormValidation.ok();
        }

        @POST
        @SuppressWarnings("unused")
        public FormValidation doCheckJwksUrl(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.trim().isEmpty()) {
                return FormValidation.error(
                        "JWKS URL cannot be empty. Please provide a valid URL to fetch the JWKS from.");
            }

            String trimmedValue = value.trim();

            // Basic URL format validation
            try {
                new URL(trimmedValue);
            } catch (MalformedURLException e) {
                return FormValidation.error("Invalid URL format: " + e.getMessage());
            }

            // Attempt to fetch and validate JWKS
            try {
                JWKSet jwkSet = JWKSet.load(new URL(trimmedValue));
                if (jwkSet.getKeys().isEmpty()) {
                    return FormValidation.warning(
                            "JWKS endpoint is reachable but contains no keys. Make sure this is the correct endpoint.");
                }
                return FormValidation.ok(
                        "Successfully fetched JWKS with " + jwkSet.getKeys().size() + " key(s)");
            } catch (IOException e) {
                return FormValidation.error("Failed to fetch JWKS from URL: " + e.getMessage()
                        + ". Please check the URL and ensure Jenkins can reach the endpoint.");
            } catch (ParseException e) {
                return FormValidation.error("Invalid JWKS format returned from URL: " + e.getMessage()
                        + ". Please verify this is a valid JWKS endpoint.");
            } catch (Exception e) {
                return FormValidation.error("Unexpected error while validating JWKS URL: " + e.getMessage());
            }
        }

        @POST
        @SuppressWarnings("unused")
        public FormValidation doCheckAllowedAudience(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.trim().isEmpty()) {
                return FormValidation.warning(
                        "An empty audience rejects tokens in strict Bearer mode and skips audience validation otherwise.");
            }
            return FormValidation.ok();
        }
    }
}
