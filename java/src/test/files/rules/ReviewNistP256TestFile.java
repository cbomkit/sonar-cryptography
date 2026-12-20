import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

class ReviewNistP256TestFile {
    void standardName() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC"); // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
        generator.initialize(new ECGenParameterSpec("secp256r1"));
    }

    void alias() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC", "BC"); // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
        generator.initialize(new ECGenParameterSpec("prime256v1"));
    }

    void otherCurve() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
    }

    void sizeOnly() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
    }

    void jws(Payload body, String encoded, ECPrivateKey priv, ECPublicKey pub) throws Exception {
        var signer = new ECDSASigner(priv);
        var token = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).build(), body); // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
        token.sign(signer);
        token.verify(new ECDSAVerifier(pub));
        JWSObject.parse(encoded).verify(new ECDSAVerifier(pub));
        new JWSObject(new JWSHeader(JWSAlgorithm.ES256), body);
    }

    void injectedSigner(Payload body, JWSSigner signer) throws Exception {
        var token = new JWSObject(new JWSHeader(JWSAlgorithm.ES256), body); // Noncompliant {{Review this use of NIST P-256 for post-quantum migration.}}
        token.sign(signer);
    }
}
