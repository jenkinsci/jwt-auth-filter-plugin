package io.jenkins.plugins.jwt.auth.filter;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.text.ParseException;

/** Test-only key source. Production URL validation and cache behavior remain in force. */
final class TestIssuer extends Issuer {
    private final transient SigningKeys.Loader loader;

    TestIssuer(String issuer, String audience, String path, SigningKeys.Loader loader) {
        super("https://issuer.example.test/keys", audience, path);
        setExpectedIssuer(issuer);
        setRequiredScopes("jobs.read");
        this.loader = loader;
    }

    static String sign(RSAKey key, JWTClaimsSet claims) throws JOSEException {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .type(new JOSEObjectType("at+jwt"))
                        .keyID(key.getKeyID())
                        .build(),
                claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    @Override
    JWKSet loadKeys(String url) throws IOException, ParseException {
        return loader.load(url);
    }
}
