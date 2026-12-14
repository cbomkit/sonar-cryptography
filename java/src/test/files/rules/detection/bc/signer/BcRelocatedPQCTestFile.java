import java.security.SecureRandom;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.generators.CMCEKeyPairGenerator;
import org.bouncycastle.crypto.generators.LMSKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.XMSSKeyPairGenerator;
import org.bouncycastle.crypto.kems.CMCEKEMExtractor;
import org.bouncycastle.crypto.kems.FrodoKEMGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.CMCEPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.HSSSigner;
import org.bouncycastle.crypto.signers.HashMLDSASigner;
import org.bouncycastle.crypto.signers.HashSLHDSASigner;
import org.bouncycastle.crypto.signers.LMSSigner;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.crypto.signers.XMSSMTSigner;
import org.bouncycastle.crypto.signers.XMSSSigner;

/** The copies Bouncy Castle 1.84 to 1.86 added under org.bouncycastle.crypto. */
public class BcRelocatedPQCTestFile {

    void keyPairs(SecureRandom random) {
        MLDSAKeyPairGenerator mldsa = new MLDSAKeyPairGenerator(); // Noncompliant {{(Signature) ML-DSA-44}}
        mldsa.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_44));

        CMCEKeyPairGenerator cmce = new CMCEKeyPairGenerator(); // Noncompliant {{(KeyEncapsulationMechanism) Classic McEliece}}
        LMSKeyPairGenerator lms = new LMSKeyPairGenerator(); // Noncompliant {{(Signature) LMS}}
        XMSSKeyPairGenerator xmss = new XMSSKeyPairGenerator(); // Noncompliant {{(Signature) XMSS}}
    }

    void signers(byte[] key) {
        SLHDSASigner slhdsa = new SLHDSASigner(); // Noncompliant {{(Signature) SLH-DSA-SHA2-192f}}
        slhdsa.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_192f, key));

        MLDSASigner mldsa = new MLDSASigner(); // Noncompliant {{(Signature) ML-DSA-87}}
        mldsa.init(true, new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, key));

        HashMLDSASigner hashMldsa = new HashMLDSASigner(); // Noncompliant {{(Signature) HashML-DSA}}

        // the pre-hash signers pick their digest themselves when the key's set is pure
        HashSLHDSASigner hashSlhdsaPure = new HashSLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA-SHA2-128s-SHA-256}}
        hashSlhdsaPure.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_128s, key));

        HashMLDSASigner hashMldsaPure = new HashMLDSASigner(); // Noncompliant {{(Signature) HashML-DSA-65-SHA-512}}
        hashMldsaPure.init(true, new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, key));

        LMSSigner lms = new LMSSigner(); // Noncompliant {{(Signature) LMS}}
        HSSSigner hss = new HSSSigner(); // Noncompliant {{(Signature) HSS}}
        XMSSSigner xmss = new XMSSSigner(); // Noncompliant {{(Signature) XMSS}}
        XMSSMTSigner xmssmt = new XMSSMTSigner(); // Noncompliant {{(Signature) XMSSMT}}
    }

    void kems(SecureRandom random, byte[] key, AsymmetricKeyParameter publicKey) {
        MLKEMGenerator generator = new MLKEMGenerator(random); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-768}}
        SecretWithEncapsulation secret =
                generator.generateEncapsulated(new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, key));

        MLKEMExtractor extractor = new MLKEMExtractor(new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_512, key)); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-512}}

        FrodoKEMGenerator frodo = new FrodoKEMGenerator(random); // Noncompliant {{(KeyEncapsulationMechanism) FrodoKEM}}
        frodo.generateEncapsulated(publicKey);
    }

    void cmceExtractor(CMCEPrivateKeyParameters key) {
        CMCEKEMExtractor extractor = new CMCEKEMExtractor(key); // Noncompliant {{(KeyEncapsulationMechanism) Classic McEliece}}
    }
}
