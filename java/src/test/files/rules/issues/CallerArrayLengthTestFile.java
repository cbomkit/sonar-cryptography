import java.security.Key;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

class CallerArrayLengthTestFile {
    void init(Key key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // Noncompliant {{(AuthenticatedEncryption) AES-GCM}}
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv, 0, iv.length));
    }

    void caller(Key key) throws Exception {
        init(key, new byte[12]);
        fromString("0123456789abcdef");
    }

    void fromString(String value) {
        new SecretKeySpec(value.getBytes(), "AES"); // Noncompliant {{(SecretKey) AES}}
    }
}
