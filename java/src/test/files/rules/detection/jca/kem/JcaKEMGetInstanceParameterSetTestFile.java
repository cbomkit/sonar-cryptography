import java.security.PublicKey;
import javax.crypto.KEM;

public class JcaKEMGetInstanceParameterSetTestFile {

    public KEM.Encapsulated test(PublicKey publicKey) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-1024"); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-1024}}
        return kem.newEncapsulator(publicKey).encapsulate();
    }
}
