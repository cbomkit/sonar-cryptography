import java.security.GeneralSecurityException;
import java.security.Provider;
import javax.crypto.KeyGenerator;

public class JcaKeyGeneratorGetInstanceTestFile {

    public void generateKey(Provider provider) throws GeneralSecurityException {
        KeyGenerator.getInstance("AES"); // Noncompliant {{(SecretKey) AES}}
        KeyGenerator.getInstance("HmacSHA256"); // Noncompliant {{(SecretKey) HMAC}}
        KeyGenerator.getInstance("ML-KEM", "BC"); // Noncompliant {{(SecretKey) ML-KEM}}
        KeyGenerator.getInstance("ChaCha20", provider); // Noncompliant {{(SecretKey) ChaCha20}}
    }
}
