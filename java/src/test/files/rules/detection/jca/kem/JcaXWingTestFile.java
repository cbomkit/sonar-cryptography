import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class JcaXWingTestFile {

    public KEM.Encapsulated encapsulate(PublicKey publicKey) throws Exception {
        KEM kem = KEM.getInstance("X-Wing", "BC"); // Noncompliant {{(KeyEncapsulationMechanism) X-Wing}}
        return kem.newEncapsulator(publicKey).encapsulate();
    }

    public SecretKey decapsulate(PrivateKey privateKey, byte[] ciphertext) throws Exception {
        KEM kem = KEM.getInstance("XWing", "BC"); // Noncompliant {{(KeyEncapsulationMechanism) X-Wing}}
        return kem.newDecapsulator(privateKey).decapsulate(ciphertext);
    }

    public KeyPair generate() throws Exception {
        return KeyPairGenerator.getInstance("XWING", "BC") // Noncompliant {{(Key) X-Wing}}
                .generateKeyPair();
    }

    public KeyPair generateByOid() throws Exception {
        return KeyPairGenerator.getInstance("1.3.6.1.4.1.62253.25722", "BC") // Noncompliant {{(Key) X-Wing}}
                .generateKeyPair();
    }

    public KeyPair generateWithSize() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("X-Wing", "BC"); // Noncompliant {{(Key) X-Wing}}
        generator.initialize(256); // Bouncy Castle ignores the size
        return generator.generateKeyPair();
    }
}
