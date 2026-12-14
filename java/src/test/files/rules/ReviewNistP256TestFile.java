import java.security.KeyPairGenerator;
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
}
