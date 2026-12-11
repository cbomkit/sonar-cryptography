import java.security.SecureRandom;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;

/** The copies Bouncy Castle 1.82 added under org.bouncycastle.crypto. */
public class BcRelocatedPQCTestFile {

    void keyPair(SecureRandom random) {
        MLDSAKeyPairGenerator mldsa = new MLDSAKeyPairGenerator(); // Noncompliant {{(Signature) ML-DSA-44}}
        mldsa.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_44));
    }

    void signer(byte[] key) {
        SLHDSASigner signer = new SLHDSASigner(); // Noncompliant {{(Signature) SLH-DSA-SHA2-192f}}
        signer.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_192f, key));
    }
}
