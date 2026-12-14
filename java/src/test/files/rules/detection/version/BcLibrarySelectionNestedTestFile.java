import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.crypto.digests.SHA256Digest;

public class BcLibrarySelectionNestedTestFile {

    void sign(byte[] seed) {
        // RSADigestSigner's rule set and its init rule serve every release; the key parameters
        // given to init are read by a rule set for 1.84 on, followed from the init call
        Signer signer = new RSADigestSigner(new SHA256Digest());
        signer.init(true, new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed));
    }
}
