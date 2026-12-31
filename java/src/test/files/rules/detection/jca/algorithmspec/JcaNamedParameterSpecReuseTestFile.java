import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;

class JcaNamedParameterSpecReuseTestFile {
    void reinitialized() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(new NamedParameterSpec("ML-KEM-512"));
        generator.generateKeyPair();
        generator.initialize(new NamedParameterSpec("ML-KEM-768"));
        generator.generateKeyPair();
        generator.initialize(new NamedParameterSpec("ML-KEM-1024"));
        generator.generateKeyPair();
    }
}
