import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;

public class BcLibrarySelectionTestFile {

    void signers(CipherParameters key) {
        // rule set for 1.79 to 1.85: runs for bcprov@1.81 and bcprov@1.85, not bcprov@1.86
        org.bouncycastle.pqc.crypto.mldsa.MLDSASigner old =
                new org.bouncycastle.pqc.crypto.mldsa.MLDSASigner();
        old.init(true, key);

        // rule set for 1.84 on: runs for bcprov@1.85 and bcprov@1.86, not bcprov@1.81
        org.bouncycastle.crypto.signers.MLDSASigner copy =
                new org.bouncycastle.crypto.signers.MLDSASigner();
        copy.init(true, key);

        // rule set for every release: always runs
        RSAKeyPairGenerator rsa = new RSAKeyPairGenerator();
    }
}
