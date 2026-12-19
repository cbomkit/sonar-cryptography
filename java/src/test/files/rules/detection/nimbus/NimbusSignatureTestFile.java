import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;

class NimbusSignatureTestFile {
    void issue(String body, String token, ECPrivateKey privateKey, ECPublicKey publicKey) throws Exception {
        JWSObject jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).build(), new Payload(body)); // Noncompliant {{(Signature) ECDSA-secp256r1-SHA-256}}
        jws.sign(new ECDSASigner(privateKey));
        JWSObject.parse(token).verify(new ECDSAVerifier(publicKey)); // Noncompliant {{(Signature) ECDSA}}
    }

    void jwt(JWTClaimsSet claims, OctetKeyPair privateKey, OctetKeyPair publicKey) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.EdDSA), claims);
        JWSSigner signer = new Ed25519Signer(privateKey); // Noncompliant {{(Signature) Ed25519}}
        JWSVerifier verifier = new Ed25519Verifier(publicKey); // Noncompliant {{(Signature) Ed25519}}
        jwt.sign(signer);
        jwt.verify(verifier);
    }
}
