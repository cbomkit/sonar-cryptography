import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;

public class JcaKeyPairGeneratorGetInstanceTestFile {
    public void test() throws GeneralSecurityException {
        KeyPairGenerator.getInstance("RSA"); // Noncompliant {{(Key) RSA}}
        KeyPairGenerator.getInstance("ML-KEM", "BC"); // Noncompliant {{(Key) ML-KEM}}
        KeyPairGenerator.getInstance("RSASSA-PSS"); // Noncompliant {{(Key) RSA-PSS}}
        KeyPairGenerator.getInstance("1.2.840.113549.1.1.1"); // Noncompliant {{(Key) 1.2.840.113549.1.1.1}}
    }
}
