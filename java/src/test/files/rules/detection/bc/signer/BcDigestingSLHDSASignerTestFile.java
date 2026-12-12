import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.pqc.crypto.DigestingMessageSigner;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner;
import org.bouncycastle.pqc.crypto.sphincsplus.SPHINCSPlusPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.sphincsplus.SPHINCSPlusSigner;

/** DigestingMessageSigner hashes the message, then signs the digest with pure SLH-DSA. */
public class BcDigestingSLHDSASignerTestFile {

    void slhDsa(byte[] key) {
        DigestingMessageSigner signer = new DigestingMessageSigner(new SLHDSASigner(), new SHA256Digest()); // Noncompliant {{(Signature) SLH-DSA-SHA2-128s}} {{(Signature) SLH-DSA}} {{(MessageDigest) SHA-256}}
        signer.init(true, new SLHDSAPrivateKeyParameters(SLHDSAParameters.sha2_128s, key));
    }

    void sphincsPlus(SPHINCSPlusPrivateKeyParameters key) {
        DigestingMessageSigner signer = new DigestingMessageSigner(new SPHINCSPlusSigner(), new SHA256Digest()); // Noncompliant {{(Signature) SLH-DSA}} {{(Signature) SLH-DSA}} {{(MessageDigest) SHA-256}}
        signer.init(true, key);
    }
}
