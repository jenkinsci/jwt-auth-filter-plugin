package io.jenkins.plugins.jwt.auth.filter;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Pure policy checks shared by all JWT entry points. */
final class TokenPolicy {
    private static final Set<String> ACCESS_TYPES = Set.of("at+jwt", "application/at+jwt");
    private static final Set<String> METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE");
    private static final long CLOCK_SKEW_SECONDS = 60;

    private TokenPolicy() {}

    static boolean nonBlank(String value) {
        return value != null && !value.isBlank();
    }

    static boolean identifier(String value) {
        return nonBlank(value)
                && value.equals(value.strip())
                && value.length() <= 256
                && value.chars().noneMatch(Character::isISOControl);
    }

    static boolean validUsername(String name) {
        return identifier(name)
                && !name.equalsIgnoreCase("SYSTEM")
                && !name.equalsIgnoreCase("anonymous")
                && !name.equalsIgnoreCase("authenticated")
                && !name.equals(".")
                && !name.equals("..")
                && !name.contains("/")
                && !name.contains("\\");
    }

    static Set<String> csv(String value) {
        if (!nonBlank(value)) {
            return Set.of();
        }
        return Arrays.stream(value.split(",", -1)).map(String::strip).collect(Collectors.toUnmodifiableSet());
    }

    static boolean validMethods(String methods) {
        return nonBlank(methods) && METHODS.containsAll(csv(methods));
    }

    static boolean acceptsMethod(String methods, String method) {
        return validMethods(methods) && method != null && csv(methods).contains(method);
    }

    static boolean matchesIssuer(String expected, String audience, String actual, List<String> audiences) {
        return nonBlank(expected)
                && expected.equals(actual)
                && nonBlank(audience)
                && audiences != null
                && audiences.contains(audience);
    }

    static boolean validTimes(Date issuedAt, Date notBefore, Date expiration, Instant now) {
        return issuedAt != null
                && expiration != null
                && issuedAt.before(expiration)
                && !issuedAt.toInstant().isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS))
                && now.isBefore(expiration.toInstant())
                && (notBefore == null || !now.isBefore(notBefore.toInstant()));
    }

    static boolean validMarker(String marker) {
        if (!nonBlank(marker)) {
            return true;
        }
        String[] parts = marker.split("=", 2);
        return parts.length == 2 && identifier(parts[0]) && identifier(parts[1]);
    }

    static boolean accessToken(String type, String marker, Map<String, Object> claims) {
        if (type == null) {
            return false;
        }
        if (!nonBlank(marker)) {
            return ACCESS_TYPES.stream().anyMatch(type::equalsIgnoreCase);
        }
        // A generic JWT header is not sufficient to distinguish access tokens from other JWTs.
        if (!"JWT".equalsIgnoreCase(type) || !validMarker(marker)) {
            return false;
        }
        String[] parts = marker.split("=", 2);
        return parts[1].equals(claims.get(parts[0]));
    }

    static boolean hasScopes(String required, Object claim) {
        if (!nonBlank(required)) {
            return false;
        }
        Collection<?> values;
        if (claim instanceof String text) {
            values = Arrays.asList(text.split(" +"));
        } else if (claim instanceof Collection<?> list) {
            values = list;
        } else {
            return false;
        }
        Set<String> scopes = new HashSet<>();
        for (Object value : values) {
            if (!(value instanceof String scope) || !identifier(scope) || scope.contains(" ")) {
                return false;
            }
            scopes.add(scope);
        }
        return scopes.containsAll(Arrays.asList(required.strip().split(" +")));
    }
}
