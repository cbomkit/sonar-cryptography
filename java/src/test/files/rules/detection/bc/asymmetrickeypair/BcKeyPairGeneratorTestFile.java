import java.security.SecureRandom;
import org.bouncycastle.crypto.generators.CramerShoupKeyPairGenerator;
import org.bouncycastle.crypto.generators.DSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.ECCSIKeyPairGenerator;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.SM2KeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.newhope.NHKeyPairGenerator;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator;
import org.bouncycastle.pqc.legacy.crypto.mceliece.McElieceCCA2KeyPairGenerator;
import org.bouncycastle.pqc.legacy.crypto.mceliece.McElieceKeyPairGenerator;

public class BcKeyPairGeneratorTestFile {

    void classical(SecureRandom random) {
        Ed25519KeyPairGenerator ed25519 = new Ed25519KeyPairGenerator(); // Noncompliant {{(Signature) Ed25519}}
        ed25519.init(new Ed25519KeyGenerationParameters(random));

        X25519KeyPairGenerator x25519 = new X25519KeyPairGenerator(); // Noncompliant {{(KeyAgreement) x25519}}
        x25519.init(new X25519KeyGenerationParameters(random));

        // a subclass of ECKeyPairGenerator, reported once as SM2
        SM2KeyPairGenerator sm2 = new SM2KeyPairGenerator(); // Noncompliant {{(Signature) SM2}}

        ECKeyPairGenerator ec = new ECKeyPairGenerator(); // Noncompliant {{(PublicKeyEncryption) EC}}

        DSAKeyPairGenerator dsa = new DSAKeyPairGenerator(); // Noncompliant {{(Signature) DSA}}
    }

    void postQuantum(SecureRandom random) {
        MLDSAKeyPairGenerator mldsa = new MLDSAKeyPairGenerator(); // Noncompliant {{(Signature) ML-DSA-65}}
        mldsa.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_65));

        MLKEMKeyPairGenerator mlkem = new MLKEMKeyPairGenerator(); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-768}}
        mlkem.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));

        SLHDSAKeyPairGenerator slhdsa = new SLHDSAKeyPairGenerator(); // Noncompliant {{(Signature) SLH-DSA-SHAKE-256f}}
        slhdsa.init(new SLHDSAKeyGenerationParameters(random, SLHDSAParameters.shake_256f));

        XWingKeyPairGenerator xwing = new XWingKeyPairGenerator(); // Noncompliant {{(KeyEncapsulationMechanism) X-Wing}}
        xwing.init(new XWingKeyGenerationParameters(random));
    }

    void parameterSetUnknown(SecureRandom random, MLDSAParameters parameters) {
        // the parameter set is not known statically, so none is reported
        MLDSAKeyPairGenerator mldsa = new MLDSAKeyPairGenerator(); // Noncompliant {{(Signature) ML-DSA}}
        mldsa.init(new MLDSAKeyGenerationParameters(random, parameters));
    }

    void lessCommon() {
        CramerShoupKeyPairGenerator cramerShoup = new CramerShoupKeyPairGenerator(); // Noncompliant {{(PublicKeyEncryption) Cramer-Shoup}}
        ECCSIKeyPairGenerator eccsi = new ECCSIKeyPairGenerator(); // Noncompliant {{(Signature) ECCSI}}
        NHKeyPairGenerator newHope = new NHKeyPairGenerator(); // Noncompliant {{(KeyAgreement) NewHope}}
        McElieceKeyPairGenerator mcEliece = new McElieceKeyPairGenerator(); // Noncompliant {{(PublicKeyEncryption) McEliece}}
        McElieceCCA2KeyPairGenerator mcElieceCca2 = new McElieceCCA2KeyPairGenerator(); // Noncompliant {{(PublicKeyEncryption) McEliece}}
    }
}
