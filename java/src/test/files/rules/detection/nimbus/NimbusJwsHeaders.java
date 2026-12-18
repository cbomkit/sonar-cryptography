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

class NimbusJwsHeaders {
    void independentTokens(Payload body, JWTClaimsSet claims, ECPrivateKey priv, ECPublicKey pub) throws Exception {
        JWSSigner signer = new ECDSASigner(priv); // Noncompliant {{(Signature) ECDSA-secp384r1-SHA-384}}
        JWSHeader.Builder builder = new JWSHeader.Builder(JWSAlgorithm.ES384);
        builder.keyID("ES256");
        JWSHeader header = builder.build();
        SignedJWT jwt = new SignedJWT(header, claims);
        JWSObject token = new JWSObject(new JWSHeader(ES256), body);
        JWSVerifier verifier = new ECDSAVerifier(pub); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        token.sign(new ECDSASigner(priv)); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        jwt.sign(signer);
        jwt.verify(new ECDSAVerifier(pub)); // Noncompliant {{(Signature) ECDSA-secp384r1-SHA-384}}
        token.verify(verifier);
        token.verify(new ECDSAVerifier(pub)); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
    }

    void curves(Payload body, ECPrivateKey key) throws Exception {
        new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES512).keyID("ES256").build(), body)
                .sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA-secp521r1-SHA-512}}
        JWSObject koblitz = new JWSObject(new JWSHeader(JWSAlgorithm.ES256K), body);
        koblitz.sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA-secp256k1-SHA-256}}
    }

    void reuse(Payload body, ECPrivateKey key, ECPublicKey pub, String encoded) throws Exception {
        JWSObject one = new JWSObject(new JWSHeader(ES256), body);
        JWSObject two = new JWSObject(new JWSHeader(ES256), body);
        JWSSigner same = new ECDSASigner(key); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        one.sign(same);
        two.sign(same);
        JWSObject other = new JWSObject(new JWSHeader(JWSAlgorithm.ES384), body);
        JWSVerifier conflicting = new ECDSAVerifier(pub); // Noncompliant {{(Signature) ECDSA}}
        one.verify(conflicting);
        other.verify(conflicting);
        JWSVerifier partlyUnknown = new ECDSAVerifier(pub); // Noncompliant {{(Signature) ECDSA}}
        two.verify(partlyUnknown);
        JWSObject.parse(encoded).verify(partlyUnknown);
    }

    static class Other {
        static final JWSAlgorithm ES256 = JWSAlgorithm.RS256;
    }

    void unknown(Payload body, String encoded, ECPrivateKey key, ECPublicKey pub, boolean flag) throws Exception {
        JWSObject token = new JWSObject(new JWSHeader(ES256), body);
        if (flag) token = JWSObject.parse(encoded);
        token.verify(new ECDSAVerifier(pub)); // Noncompliant {{(Signature) ECDSA}}
        JWSObject shadowed = new JWSObject(new JWSHeader(Other.ES256), body);
        shadowed.sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA}}
        JWSHeader.Builder builder = new JWSHeader.Builder(ES256);
        if (flag) builder = new JWSHeader.Builder(JWSAlgorithm.ES384);
        new JWSObject(builder.build(), body).sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA}}
        JWSAlgorithm algorithm = ES256;
        if (flag) algorithm = JWSAlgorithm.ES384;
        new JWSObject(new JWSHeader(algorithm), body).sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA}}
        new JWSObject(new JWSHeader(ES256), body);
    }

    void locals(Payload body, JWSSigner given, ECPrivateKey key, boolean flag) throws Exception {
        JWSAlgorithm alg = JWSAlgorithm.ES384;
        JWSObject original = new JWSObject(new JWSHeader(alg), body);
        JWSObject alias = original;
        alias.sign(new ECDSASigner(key)); // Noncompliant {{(Signature) ECDSA-secp384r1-SHA-384}}
        JWSSigner signer = new ECDSASigner(key); // Noncompliant {{(Signature) ECDSA}}
        if (flag) signer = given;
        original.sign(signer);
    }
}
