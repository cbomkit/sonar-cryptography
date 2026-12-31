import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;

class JcaNamedParameterSpecTestFile {
    void mlKem() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(new NamedParameterSpec("ML-KEM-1024"));
    }

    void mlDsaWithRandom(SecureRandom random) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-87");
        generator.initialize(spec, random);
    }

    void parameterSetInBothPlaces() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM-512"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(new NamedParameterSpec("ML-KEM-512"));
    }

    void withoutInitialize() throws GeneralSecurityException {
        KeyPairGenerator.getInstance("ML-KEM-768"); // Noncompliant {{(Key) ML-KEM}}
    }

    void parameterSetOfAnotherAlgorithm() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(new NamedParameterSpec("ML-DSA-87"));
    }

    void xdh() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("XDH"); // Noncompliant {{(Key) XDH}}
        generator.initialize(new NamedParameterSpec("X25519"));
    }
}
