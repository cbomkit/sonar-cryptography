import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class JcaKEMGetInstanceTestFile {

    private static final KEM CACHED;

    static {
        try {
            CACHED = KEM.getInstance("ML-KEM"); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM}}
        } catch (NoSuchAlgorithmException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    public SecretKey test(KeyPair pair) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM"); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM}}
        KEM.Encapsulated sent = kem.newEncapsulator(pair.getPublic()).encapsulate();
        return kem.newDecapsulator(pair.getPrivate()).decapsulate(sent.encapsulation());
    }

    public KEM.Encapsulated dhkem(KeyPair pair) throws Exception {
        KEM kem = KEM.getInstance("DHKEM"); // Noncompliant {{(KeyEncapsulationMechanism) DHKEM}}
        return kem.newEncapsulator(pair.getPublic()).encapsulate();
    }
}
