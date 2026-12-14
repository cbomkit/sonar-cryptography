import java.security.Provider;
import javax.crypto.KDF;
import javax.crypto.KDFParameters;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;

public class JcaKDFGetInstanceTestFile {

    public SecretKey test(byte[] ikm, byte[] salt, byte[] info) throws Exception {
        KDF kdf = KDF.getInstance("HKDF-SHA256"); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-256}}
        return kdf.deriveKey(
                "AES",
                HKDFParameterSpec.ofExtract().addIKM(ikm).addSalt(salt).thenExpand(info, 32));
    }

    public void overloads(Provider provider, KDFParameters params) throws Exception {
        KDF.getInstance("HKDF-SHA384", provider); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-384}}
        KDF.getInstance("HKDF-SHA512", "SunJCE"); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-512}}
        KDF.getInstance("HKDF-SHA256", params); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-256}}
        KDF.getInstance("hkdf-sha384", params, provider); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-384}}
        KDF.getInstance("HKDF-SHA512", null, "SunJCE"); // Noncompliant {{(KeyDerivationFunction) HKDF-SHA-512}}
    }
}
