import java.security.GeneralSecurityException;
import java.security.Signature;
import javax.crypto.KeyGenerator;

class InlineReceiverTestFile {
    void oneExplicitSize() throws GeneralSecurityException {
        KeyGenerator.getInstance("HmacSHA256").init(384); // Noncompliant {{(SecretKey) HMAC}}
        KeyGenerator.getInstance("AES").generateKey(); // Noncompliant {{(SecretKey) AES}}
    }

    void twoExplicitSizes() throws GeneralSecurityException {
        KeyGenerator.getInstance("AES").init(128); // Noncompliant {{(SecretKey) AES}}
        KeyGenerator.getInstance("HmacSHA256").init(256); // Noncompliant {{(SecretKey) HMAC}}
    }

    void separateVariables() throws GeneralSecurityException {
        KeyGenerator mac = KeyGenerator.getInstance("HmacSHA256"); // Noncompliant {{(SecretKey) HMAC}}
        mac.init(384);
        KeyGenerator aes = KeyGenerator.getInstance("AES"); // Noncompliant {{(SecretKey) AES}}
        aes.generateKey();
    }

    boolean nestedCalls() throws GeneralSecurityException {
        return Signature.getInstance("SHA256withDSA").verify( // Noncompliant {{(Signature) DSA-SHA-256}}
                Signature.getInstance("SHA384withDSA").sign()); // Noncompliant {{(Signature) DSA-SHA-384}}
    }

    void mixedReceivers() throws GeneralSecurityException {
        KeyGenerator aes = (KeyGenerator.getInstance("AES")); // Noncompliant {{(SecretKey) AES}}
        (KeyGenerator.getInstance("AES")).init(192); // Noncompliant {{(SecretKey) AES}}
        aes.init(128);
    }
}
