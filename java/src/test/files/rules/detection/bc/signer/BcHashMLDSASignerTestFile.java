import org.bouncycastle.pqc.crypto.mldsa.HashMLDSASigner;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

class BcHashMLDSASignerTestFile {

    void test(){
        HashMLDSASigner signer = new HashMLDSASigner(); // Noncompliant {{(Signature) HashML-DSA-44-SHA-512}}
        signer.init(true, new MLDSAKeyParameters(true, MLDSAParameters.ml_dsa_44_with_sha512));
    }

    void pureParameterSet(byte[] key) {
        // HashMLDSASigner pre-hashes with a pure parameter set too, using SHA-512
        HashMLDSASigner signer = new HashMLDSASigner(); // Noncompliant {{(Signature) HashML-DSA-65-SHA-512}}
        signer.init(true, new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, key));
    }

    void pureParameterSetVerify(byte[] key) {
        HashMLDSASigner signer = new HashMLDSASigner(); // Noncompliant {{(Signature) HashML-DSA-87-SHA-512}}
        signer.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, key));
    }

    void parameterSetUnknown(MLDSAPrivateKeyParameters key) {
        // the key is not built here: the signer still pre-hashes, but with no known parameter set
        HashMLDSASigner signer = new HashMLDSASigner(); // Noncompliant {{(Signature) HashML-DSA}}
        signer.init(true, key);
    }

    void pureSignerWithPreHashKey() {
        // Bouncy Castle rejects this pairing at init; the key's parameter set is reported as written
        MLDSASigner signer = new MLDSASigner(); // Noncompliant {{(Signature) HashML-DSA-44-SHA-512}}
        signer.init(true, new MLDSAKeyParameters(true, MLDSAParameters.ml_dsa_44_with_sha512));
    }
}
