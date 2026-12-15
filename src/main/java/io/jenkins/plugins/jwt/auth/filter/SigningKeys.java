package io.jenkins.plugins.jwt.auth.filter;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.io.IOException;
import java.text.ParseException;
import java.time.Duration;
import java.util.Set;
import java.util.function.LongSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** One bounded key set per issuer. Unknown keys share a refresh cooldown, including after an outage. */
final class SigningKeys {
    private static final Logger LOG = LoggerFactory.getLogger(SigningKeys.class);
    private static final long TTL = Duration.ofMinutes(5).toNanos();
    private static final long RETRY = Duration.ofSeconds(30).toNanos();
    static final Set<String> ALGORITHMS =
            Set.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512");

    interface Loader {
        JWKSet load(String url) throws IOException, ParseException;
    }

    private final Loader loader;
    private final LongSupplier clock;
    private JWKSet keys;
    private long loaded;
    private Long attempted;

    SigningKeys(Loader loader, LongSupplier clock) {
        this.loader = loader;
        this.clock = clock;
    }

    synchronized JWK find(String url, String kid) {
        if (!JwksEndpoint.isValid(url) || !TokenPolicy.identifier(kid)) {
            return null;
        }
        long now = clock.getAsLong();
        if (keys != null && now - loaded >= TTL) {
            keys = null;
        }
        if ((keys == null || keys.getKeyByKeyId(kid) == null) && (attempted == null || now - attempted >= RETRY)) {
            attempted = now;
            try {
                keys = loader.load(url);
                loaded = clock.getAsLong();
            } catch (IOException | ParseException | RuntimeException e) {
                LOG.warn("JWKS refresh failed ({})", e.getClass().getSimpleName());
                return null;
            }
        }
        if (keys == null) {
            return null;
        }
        JWK match = null;
        for (JWK key : keys.getKeys()) {
            if (kid.equals(key.getKeyID())) {
                if (match != null) {
                    return null;
                }
                match = key;
            }
        }
        return match;
    }

    static JWSVerifier verifier(JWK key, String algorithm) throws JOSEException {
        if (key == null
                || key.isPrivate()
                || !ALGORITHMS.contains(algorithm)
                || (key.getAlgorithm() != null
                        && !algorithm.equals(key.getAlgorithm().getName()))
                || (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse()))
                || (key.getKeyOperations() != null && !key.getKeyOperations().contains(KeyOperation.VERIFY))) {
            return null;
        }
        if (key instanceof RSAKey rsa && !algorithm.startsWith("ES")) {
            var publicKey = rsa.toRSAPublicKey();
            return publicKey.getModulus().bitLength() >= 2048 ? new RSASSAVerifier(publicKey) : null;
        }
        if (key instanceof ECKey ec && algorithm.startsWith("ES")) {
            return new ECDSAVerifier(ec.toECPublicKey());
        }
        return null;
    }
}
