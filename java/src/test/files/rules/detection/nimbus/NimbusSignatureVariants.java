import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.OctetKeyPair;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Set;

class NimbusSignatureVariants {
    void overloads(JWSHeader header, Payload body, PrivateKey key, ECPrivateKey priv, ECPublicKey pub, ECKey jwk, OctetKeyPair pair) throws Exception {
        new JWSObject(header, body).sign(new ECDSASigner(priv, Set.of())); // Noncompliant {{(Signature) ECDSA}}
        new JWSObject(header, body).sign(new ECDSASigner(key, Curve.P_384)); // Noncompliant {{(Signature) ECDSA}}
        new JWSObject(header, body).sign(new ECDSASigner(key, Curve.P_256, Set.of())); // Noncompliant {{(Signature) ECDSA}}
        new JWSObject(header, body).sign(new ECDSASigner(jwk)); // Noncompliant {{(Signature) ECDSA}}
        new JWSObject(header, body).sign(new ECDSASigner(jwk, Set.of())); // Noncompliant {{(Signature) ECDSA}}
        new ECDSAVerifier(jwk); // Noncompliant {{(Signature) ECDSA}}
        new ECDSAVerifier(pub, Set.of()); // Noncompliant {{(Signature) ECDSA}}
        new Ed25519Verifier(pair, Set.of()); // Noncompliant {{(Signature) Ed25519}}
    }

    void reuse(Payload body, ECPrivateKey key) throws Exception {
        JWSSigner signer = new ECDSASigner(key);
        JWSObject first = new JWSObject(new JWSHeader(JWSAlgorithm.ES256), body); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        JWSObject second = new JWSObject(new JWSHeader(JWSAlgorithm.ES256), body); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        first.sign(signer);
        second.sign(signer);
    }

    void noTokenConstructor(JWSObject token, ECPrivateKey key) throws Exception {
        new ECDSASigner(key);
        token.sign(new ECDSASigner(key));
    }

    void unknownProvider(JWSObject token, JWSSigner signer, JWSVerifier verifier) throws Exception {
        new JWSHeader.Builder(JWSAlgorithm.ES256).build();
        token.sign(signer);
        token.verify(verifier);
        new Other.ECDSASigner();
    }

    static class Other {
        static class ECDSASigner {}
    }
}
