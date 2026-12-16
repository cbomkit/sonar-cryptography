import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

class JcaECGenParameterSpecTestFile {
    void generateKey() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC"); // Noncompliant {{(Key) EC}}
        generator.initialize(new ECGenParameterSpec("secp256k1"));
    }
}
