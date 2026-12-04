import java.security.KeyPair;
import javax.crypto.KEM;
import javax.crypto.SecretKey;

public class JcaKEMGetInstanceTestFile {

    public SecretKey test(KeyPair pair) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM"); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM}}
        KEM.Encapsulated sent = kem.newEncapsulator(pair.getPublic()).encapsulate();
        return kem.newDecapsulator(pair.getPrivate()).decapsulate(sent.encapsulation());
    }
}
