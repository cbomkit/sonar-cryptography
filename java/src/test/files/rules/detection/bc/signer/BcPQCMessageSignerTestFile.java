import org.bouncycastle.pqc.crypto.mayo.MayoParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mayo.MayoSigner;
import org.bouncycastle.pqc.crypto.slhdsa.HashSLHDSASigner;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner;
import org.bouncycastle.pqc.crypto.snova.SnovaParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaPublicKeyParameters;
import org.bouncycastle.pqc.crypto.snova.SnovaSigner;

public class BcPQCMessageSignerTestFile {

    void slhDsa(byte[] key) {
        SLHDSASigner signer = new SLHDSASigner(); // Noncompliant {{(Signature) SLH-DSA-SHA2-128s}}
        signer.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_128s, key));
    }

    void hashSlhDsa(byte[] key) {
        HashSLHDSASigner signer = new HashSLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA-SHA2-256f-SHA-512}}
        signer.init(false, new SLHDSAPublicKeyParameters(SLHDSAParameters.sha2_256f_with_sha512, key));
    }

    void hashSlhDsaShake(byte[] key) {
        HashSLHDSASigner signer = new HashSLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA-SHAKE-128s-SHAKE128}}
        signer.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.shake_128s_with_shake128, key));
    }

    void hashSlhDsaPureParameterSet(byte[] key) {
        // HashSLHDSASigner pre-hashes with a pure parameter set too, using SHA-256 for SHA2-128s
        HashSLHDSASigner signer = new HashSLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA-SHA2-128s-SHA-256}}
        signer.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_128s, key));
    }

    void hashSlhDsaPureShakeParameterSet(byte[] key) {
        HashSLHDSASigner signer = new HashSLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA-SHAKE-256f-SHAKE256}}
        signer.init(false, new SLHDSAPublicKeyParameters(SLHDSAParameters.shake_256f, key));
    }

    void hashSlhDsaParameterSetUnknown(SLHDSAPrivateKeyParameters key) {
        // the key is not built here: the signer still pre-hashes, but with no known digest
        HashSLHDSASigner signer = new HashSLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA}}
        signer.init(true, key);
    }

    void pureSignerWithPreHashKey(byte[] key) {
        // Bouncy Castle rejects this pairing at init; the key's parameter set is reported as written
        SLHDSASigner signer = new SLHDSASigner(); // Noncompliant {{(Signature) HashSLH-DSA-SHA2-128s-SHA-256}}
        signer.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_128s_with_sha256, key));
    }

    void mayo(byte[] key) {
        MayoSigner signer = new MayoSigner(); // Noncompliant {{(Signature) MAYO_2}}
        signer.init(true, new MayoPrivateKeyParameters(MayoParameters.mayo2, key));
    }

    void snova(byte[] key) {
        SnovaSigner signer = new SnovaSigner(); // Noncompliant {{(Signature) SNOVA_24_5_4_SHAKE_ESK}}
        signer.init(false, new SnovaPublicKeyParameters(SnovaParameters.SNOVA_24_5_4_SHAKE_ESK, key));
    }

    void parameterSetUnknown(SLHDSAPrivateKeyParameters key) {
        // the key is not built here, so no parameter set is reported
        SLHDSASigner signer = new SLHDSASigner(); // Noncompliant {{(Signature) SLH-DSA}}
        signer.init(true, key);
    }
}
