import java.security.SecureRandom;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.agreement.X448Agreement;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;

public class BcRawAgreementAndXWingTestFile {

    void x25519(X25519PrivateKeyParameters key) {
        X25519Agreement agreement = new X25519Agreement(); // Noncompliant {{(KeyAgreement) x25519}}
        agreement.init(key);
    }

    void x448(X448PrivateKeyParameters key) {
        X448Agreement agreement = new X448Agreement(); // Noncompliant {{(KeyAgreement) x448}}
        agreement.init(key);
    }

    void xwing(SecureRandom random, AsymmetricKeyParameter publicKey, byte[] privateKey) {
        XWingKEMGenerator generator = new XWingKEMGenerator(random); // Noncompliant {{(KeyEncapsulationMechanism) X-Wing}}
        SecretWithEncapsulation secret = generator.generateEncapsulated(publicKey);

        XWingKEMExtractor extractor = new XWingKEMExtractor(new XWingPrivateKeyParameters(privateKey)); // Noncompliant {{(KeyEncapsulationMechanism) X-Wing}}
    }
}
