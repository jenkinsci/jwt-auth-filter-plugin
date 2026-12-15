package io.jenkins.plugins.jwt.auth.filter;

import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Extension;
import hudson.util.FormValidation;
import java.util.ArrayList;
import java.util.List;
import jenkins.model.GlobalConfiguration;
import jenkins.model.GlobalConfigurationCategory;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.verb.POST;

/**
 * Global configuration for JWT Bearer Token authentication plugin.
 */
@Extension
@Symbol("jwtBearer")
public class JwtBearerTokenFilterConfiguration extends GlobalConfiguration {

    private volatile List<Issuer> issuers;
    private volatile List<ProtectedResourceMetadata> protectedResources;

    @DataBoundConstructor
    public JwtBearerTokenFilterConfiguration() {
        load();
    }

    public static JwtBearerTokenFilterConfiguration getInstance() {
        return GlobalConfiguration.all().get(JwtBearerTokenFilterConfiguration.class);
    }

    @Override
    public @NonNull String getDisplayName() {
        return "JWT Bearer Token Authentication";
    }

    @Override
    public boolean configure(StaplerRequest2 req, JSONObject json) throws FormException {
        req.bindJSON(this, json);
        save();
        return true;
    }

    public List<Issuer> getIssuers() {
        return issuers != null ? List.copyOf(issuers) : List.of();
    }

    @DataBoundSetter
    public void setIssuers(List<Issuer> issuers) {
        this.issuers = issuers != null ? new ArrayList<>(issuers) : new ArrayList<>();
    }

    public List<ProtectedResourceMetadata> getProtectedResources() {
        return protectedResources != null ? List.copyOf(protectedResources) : List.of();
    }

    @DataBoundSetter
    public void setProtectedResources(List<ProtectedResourceMetadata> protectedResources) {
        this.protectedResources = protectedResources != null ? new ArrayList<>(protectedResources) : new ArrayList<>();
    }

    public boolean isProtectedResourceMetadataEnabled() {
        return getProtectedResources().stream().anyMatch(this::isMetadataConfigured);
    }

    public String getEffectiveResource(ProtectedResourceMetadata protectedResourceMetadata) {
        if (protectedResourceMetadata == null) {
            return null;
        }
        String rootUrl = Jenkins.get().getRootUrl();
        if (!isNonBlank(rootUrl)) {
            return null;
        }
        rootUrl = trimTrailingSlash(rootUrl);
        String normalizedProtectedPath = normalizePath(protectedResourceMetadata.getPath());
        if ("/".equals(normalizedProtectedPath)) {
            return rootUrl + "/";
        }
        return rootUrl + "/" + normalizedProtectedPath.substring(1);
    }

    public String getProtectedResourceMetadataUrl(ProtectedResourceMetadata protectedResourceMetadata) {
        if (protectedResourceMetadata == null) {
            return null;
        }
        String rootUrl = Jenkins.get().getRootUrl();
        if (!isNonBlank(rootUrl)) {
            return null;
        }
        rootUrl = trimTrailingSlash(rootUrl);
        String normalizedProtectedPath = normalizePath(protectedResourceMetadata.getPath());
        if ("/".equals(normalizedProtectedPath)) {
            return rootUrl + "/" + ProtectedResourceMetadataAction.WELL_KNOWN_PATH;
        }
        return rootUrl + "/" + ProtectedResourceMetadataAction.WELL_KNOWN_PATH + normalizedProtectedPath;
    }

    public boolean isProtectedResource(String requestURI, String contextPath) {
        return findProtectedResource(requestURI, contextPath) != null;
    }

    public ProtectedResourceMetadata findProtectedResource(String requestURI, String contextPath) {

        String path = normalizePath(requestURI);
        if (isNonBlank(contextPath) && (path.equals(contextPath) || path.startsWith(contextPath + "/"))) {
            path = path.substring(contextPath.length());
        }
        return getProtectedResourceMetadataForWellKnownPath(path);
    }

    public ProtectedResourceMetadata getProtectedResourceMetadataForWellKnownPath(String wellKnownPath) {
        String normalizedWellKnownPath = normalizePath(wellKnownPath);
        return getProtectedResources().stream()
                .filter(this::isMetadataConfigured)
                .filter(resourceMetadata ->
                        normalizePath(resourceMetadata.getPath()).equals(normalizedWellKnownPath))
                .findFirst()
                .orElse(null);
    }

    private boolean isMetadataConfigured(ProtectedResourceMetadata metadata) {
        return metadata != null && isNonBlank(metadata.getPath()) && isNonBlank(metadata.getAuthorizationServer());
    }

    private static boolean isNonBlank(String value) {
        return value != null && !value.trim().isEmpty();
    }

    private static String trimTrailingSlash(String value) {
        if (!isNonBlank(value)) {
            return "";
        }
        String trimmedValue = value;
        while (trimmedValue.endsWith("/") && trimmedValue.length() > 1) {
            trimmedValue = trimmedValue.substring(0, trimmedValue.length() - 1);
        }
        return trimmedValue;
    }

    private static String normalizePath(String value) {
        if (!isNonBlank(value)) {
            return "/";
        }
        String normalizedValue = value.trim();
        if (!normalizedValue.startsWith("/")) {
            normalizedValue = "/" + normalizedValue;
        }
        return trimTrailingSlash(normalizedValue);
    }

    @Override
    public @NonNull GlobalConfigurationCategory getCategory() {
        return GlobalConfigurationCategory.get(GlobalConfigurationCategory.Security.class);
    }

    /**
     * Returns the first issuer that matches the request URI path patterns.
     * @param requestURI The request URI
     * @return The matching issuer, or null if none matches
     */
    public Issuer getMatchingIssuer(String requestURI) {
        if (issuers == null || issuers.isEmpty()) {
            return null;
        }
        return issuers.stream()
                .filter(issuer -> issuer.matchesPath(requestURI))
                .findFirst()
                .orElse(null);
    }

    /**
     * Return if the request URI match any of the protected path patterns from any issuer
     * @param requestURI The request URI
     * @return True if the URI matches any protected path pattern, false otherwise
     */
    public boolean anyMatch(String requestURI) {
        if (issuers == null || issuers.isEmpty()) {
            return false;
        }
        return issuers.stream().anyMatch(issuer -> issuer.matchesPath(requestURI));
    }

    // Deprecated methods for backward compatibility - these are no longer used but kept for potential legacy code
    @Deprecated
    boolean anyMatch(String protectedPaths, String requestURI) {
        return Issuer.matchesPath(protectedPaths, requestURI);
    }

    @POST
    @SuppressWarnings("unused")
    public FormValidation doTestPath(@QueryParameter String protectedPaths, @QueryParameter String testPath) {
        Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        return Issuer.testPath(protectedPaths, testPath);
    }
}
