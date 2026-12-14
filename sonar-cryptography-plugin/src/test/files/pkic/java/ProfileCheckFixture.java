import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;

public class ProfileCheckFixture {

    void tls() throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
    }

    void encrypt() throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    }

    void digest() throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
    }

    void keyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
    }
}
