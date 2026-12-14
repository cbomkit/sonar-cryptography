import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.KEM;

public class JcaKEMGetInstanceParameterSetTestFile {

    public KEM.Encapsulated test(PublicKey publicKey) throws Exception {
        KEM kem = KEM.getInstance("ML-KEM-1024"); // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-1024}}
        return kem.newEncapsulator(publicKey).encapsulate();
    }

    public void independentReceivers(PublicKey pk, PrivateKey sk, Provider provider,
            SecureRandom random, AlgorithmParameterSpec params, byte[] ciphertext) throws Exception {
        KEM.getInstance("ML-KEM-512", "SunJCE") // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-512}}
                .newEncapsulator(pk, random).encapsulate();
        KEM.getInstance("ML-KEM-1024", provider) // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-1024}}
                .newDecapsulator(sk, params).decapsulate(ciphertext);
    }

    public void oid(PublicKey pk, AlgorithmParameterSpec params, SecureRandom random) throws Exception {
        KEM.getInstance("2.16.840.1.101.3.4.4.2") // Noncompliant {{(KeyEncapsulationMechanism) ML-KEM-768}}
                .newEncapsulator(pk, params, random).encapsulate();
    }
}
