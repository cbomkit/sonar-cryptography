import static java.security.spec.NamedParameterSpec.ML_KEM_1024;

import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;

class JcaNamedParameterSpecConstantsTestFile {
    void mlKem512() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(NamedParameterSpec.ML_KEM_512);
    }

    void mlKem768() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(NamedParameterSpec.ML_KEM_768);
    }

    void mlKem1024() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(NamedParameterSpec.ML_KEM_1024);
    }

    void mlDsa44() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(NamedParameterSpec.ML_DSA_44);
    }

    void mlDsa65() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(NamedParameterSpec.ML_DSA_65);
    }

    void mlDsa87() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(NamedParameterSpec.ML_DSA_87);
    }

    void reassigned() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        NamedParameterSpec spec = NamedParameterSpec.ML_KEM_512;
        spec = NamedParameterSpec.ML_KEM_768;
        generator.initialize(spec);
    }

    void staticImport() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        generator.initialize(ML_KEM_1024);
    }
}
