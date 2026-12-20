import static com.nimbusds.jose.JWSAlgorithm.ES256;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Map;

class NimbusJwsHeaders {
    void independentTokens(Payload body, JWTClaimsSet claims, ECPrivateKey priv, ECPublicKey pub) throws Exception {
        JWSSigner signer = new ECDSASigner(priv);
        JWSHeader.Builder builder = new JWSHeader.Builder(JWSAlgorithm.ES384);
        builder.keyID("ES256");
        JWSHeader header = builder.build();
        SignedJWT jwt = new SignedJWT(header, claims); // Noncompliant {{(Signature) ECDSA-secp384r1-SHA-384}}
        JWSObject token = new JWSObject(new JWSHeader(ES256), body); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        JWSVerifier verifier = new ECDSAVerifier(pub); // Noncompliant {{(Signature) ECDSA}}
        token.sign(new ECDSASigner(priv));
        jwt.sign(signer);
        jwt.verify(new ECDSAVerifier(pub)); // Noncompliant {{(Signature) ECDSA}}
        token.verify(verifier);
    }

    void curves(Payload body, ECPrivateKey key) throws Exception {
        new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES512).keyID("ES256").build(), body) // Noncompliant {{(Signature) ECDSA-secp521r1-SHA-512}}
                .sign(new ECDSASigner(key));
        JWSObject koblitz = new JWSObject(new JWSHeader(JWSAlgorithm.ES256K), body); // Noncompliant {{(Signature) ECDSA-secp256k1-SHA-256}}
        koblitz.sign(new ECDSASigner(key));
    }

    void signerParameter(Payload body, JWSSigner signer, JWSHeader header) throws Exception {
        JWSObject unsigned = new JWSObject(new JWSHeader(JWSAlgorithm.ES384), body);
        new JWSObject(new JWSHeader(ES256), body).sign(signer); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        new JWSObject(new JWSHeader(JWSAlgorithm.RS256), body).sign(signer);
        JWSObject unknown = new JWSObject(header, body);
        unknown.sign(signer);
    }

    void customHeaders(Payload body, JWTClaimsSet claims, JWSSigner signer) throws Exception {
        JWSHeader header = new JWSHeader.Builder(ES256).customParam("tenant", "ES384").build();
        SignedJWT jwt = new SignedJWT(header, claims); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        jwt.sign(signer);

        JWSHeader.Builder builder = new JWSHeader.Builder(JWSAlgorithm.ES384);
        builder.customParams(Map.of("tenant", "ES256"));
        new JWSObject(builder.build(), body).sign(signer); // Noncompliant {{(Signature) ECDSA-secp384r1-SHA-384}}

        JWSHeader other = new JWSHeader.Builder(JWSAlgorithm.RS256).customParam("tenant", "ES256").build();
        new SignedJWT(other, claims).sign(signer);
    }

    static class Other {
        static final JWSAlgorithm ES256 = JWSAlgorithm.RS256;
    }

    void unknown(Payload body, ECPrivateKey key, boolean flag) throws Exception {
        JWSObject shadowed = new JWSObject(new JWSHeader(Other.ES256), body); // Noncompliant {{(Signature) ECDSA}}
        shadowed.sign(new ECDSASigner(key));
        JWSHeader.Builder builder = new JWSHeader.Builder(ES256);
        if (flag) builder = new JWSHeader.Builder(JWSAlgorithm.ES384);
        new JWSObject(builder.build(), body).sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA}}
    }

    void locals(Payload body, ECPrivateKey key) throws Exception {
        JWSAlgorithm alg = JWSAlgorithm.ES384;
        JWSObject token = new JWSObject(new JWSHeader(alg), body); // Noncompliant {{(Signature) ECDSA-secp384r1-SHA-384}}
        JWSSigner signer = new ECDSASigner(key);
        token.sign(signer);
    }
}
