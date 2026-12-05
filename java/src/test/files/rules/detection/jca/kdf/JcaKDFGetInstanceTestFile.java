import javax.crypto.KDF;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;

public class JcaKDFGetInstanceTestFile {

    public SecretKey test(byte[] ikm, byte[] salt, byte[] info) throws Exception {
        KDF kdf = KDF.getInstance("HKDF-SHA256"); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-256}}
        return kdf.deriveKey(
                "AES",
                HKDFParameterSpec.ofExtract().addIKM(ikm).addSalt(salt).thenExpand(info, 32));
    }
}
