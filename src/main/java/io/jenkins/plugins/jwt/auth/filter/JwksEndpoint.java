package io.jenkins.plugins.jwt.auth.filter;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;

final class JwksEndpoint {
    private static final int MAX_BYTES = 256 * 1024;

    private JwksEndpoint() {}

    static boolean isValid(String value) {
        if (value == null) {
            return false;
        }
        try {
            URI uri = URI.create(value);
            return "https".equalsIgnoreCase(uri.getScheme())
                    && uri.getHost() != null
                    && uri.getUserInfo() == null
                    && uri.getFragment() == null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static String fetch(String endpoint) throws IOException {
        if (!isValid(endpoint)) {
            throw new IOException("Invalid JWKS endpoint");
        }
        HttpsURLConnection connection =
                (HttpsURLConnection) URI.create(endpoint).toURL().openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(3000);
        connection.setReadTimeout(3000);
        connection.setUseCaches(false);
        try {
            if (connection.getResponseCode() != 200 || connection.getContentLengthLong() > MAX_BYTES) {
                throw new IOException("Unexpected JWKS response");
            }
            try (InputStream input = connection.getInputStream()) {
                return read(input);
            }
        } finally {
            connection.disconnect();
        }
    }

    static String read(InputStream input) throws IOException {
        byte[] bytes = input.readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) {
            throw new IOException("JWKS response exceeds limit");
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
