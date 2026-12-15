package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class SigningKeysTest {
    private static final String URL = "https://keys.example.test/jwks";
    private static RSAKey signingKey;

    @BeforeAll
    static void generate() throws JOSEException {
        signingKey = new RSAKeyGenerator(2048).keyID("current").generate();
    }

    @Test
    void rejectsMissingUnknownAndAmbiguousIds() {
        RSAKey key = signingKey.toPublicJWK();
        SigningKeys keys = new SigningKeys(url -> new JWKSet(key), System::nanoTime);
        assertNull(keys.find(URL, null));
        assertNull(keys.find(URL, "unknown"));
        assertEquals(key, keys.find(URL, "current"));
        SigningKeys duplicate = new SigningKeys(url -> new JWKSet(List.of(key, key)), System::nanoTime);
        assertNull(duplicate.find(URL, "current"));
    }

    @Test
    void refreshesOnRotationAndBoundsRetriesDuringOutages() throws JOSEException {
        AtomicLong time = new AtomicLong();
        AtomicInteger calls = new AtomicInteger();
        RSAKey key = signingKey.toPublicJWK();
        RSAKey rotated =
                new RSAKey.Builder(key.toRSAPublicKey()).keyID("rotated").build();
        SigningKeys keys = new SigningKeys(
                url -> {
                    int attempt = calls.incrementAndGet();
                    if (attempt > 2) {
                        throw new IOException("offline");
                    }
                    return new JWKSet(attempt == 1 ? key : rotated);
                },
                time::get);
        assertEquals(key, keys.find(URL, "current"));
        assertNull(keys.find(URL, "rotated"));
        assertEquals(1, calls.get());
        time.addAndGet(Duration.ofSeconds(30).toNanos());
        assertEquals(rotated, keys.find(URL, "rotated"));
        assertNull(keys.find(URL, "current"));
        time.addAndGet(Duration.ofMinutes(5).toNanos());
        assertNull(keys.find(URL, "rotated"));
        assertNull(keys.find(URL, "other"));
        assertEquals(3, calls.get());
    }

    @Test
    void restrictsKeyTypeUsageAndAlgorithm() throws JOSEException {
        RSAKey key = signingKey.toPublicJWK();
        assertNotNull(SigningKeys.verifier(key, "RS256"));
        assertNull(SigningKeys.verifier(signingKey, "RS256"));
        assertNull(SigningKeys.verifier(key, "HS256"));
        assertNull(SigningKeys.verifier(key, "ES256"));
        RSAKey encrypted = new RSAKey.Builder(key.toRSAPublicKey())
                .keyUse(KeyUse.ENCRYPTION)
                .build();
        assertNull(SigningKeys.verifier(encrypted, "RS256"));
        RSAKey differentAlgorithm = new RSAKey.Builder(key.toRSAPublicKey())
                .algorithm(JWSAlgorithm.PS256)
                .build();
        assertNull(SigningKeys.verifier(differentAlgorithm, "RS256"));
    }
}
