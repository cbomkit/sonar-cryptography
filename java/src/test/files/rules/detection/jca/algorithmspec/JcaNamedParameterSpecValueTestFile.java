import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.util.Properties;

class JcaNamedParameterSpecValueTestFile {
    static final NamedParameterSpec CONSTANT = new NamedParameterSpec("ML-DSA-65");
    static final String NAME = "ML-DSA-65";
    static final NamedParameterSpec ML_DSA_87 = produce();
    static String mutableName = "ML-DSA-44";
    NamedParameterSpec field = new NamedParameterSpec("ML-DSA-44");

    static NamedParameterSpec produce() {
        return new NamedParameterSpec(mutableName);
    }

    void reassigned() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-44");
        spec = new NamedParameterSpec("ML-DSA-87");
        generator.initialize(spec);
    }

    void reassignedWithRandom(SecureRandom random) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-44");
        spec = new NamedParameterSpec("ML-DSA-87");
        generator.initialize(spec, random);
    }

    void reassignedAfterwards() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-87");
        generator.initialize(spec);
        spec = new NamedParameterSpec("ML-DSA-44");
    }

    void reassignedInBranch(boolean strong) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-44");
        if (strong) {
            spec = new NamedParameterSpec("ML-DSA-87");
        }
        generator.initialize(spec);
    }

    void reassignedName() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        String name = "ML-DSA-44";
        name = "ML-DSA-87";
        generator.initialize(new NamedParameterSpec(name));
    }

    void reassignedNameInBranch(boolean strong) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        String name = "ML-DSA-44";
        if (strong) {
            name = "ML-DSA-87";
        }
        generator.initialize(new NamedParameterSpec(name));
    }

    void appendedName() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        String name = "";
        name += "ML-DSA-87";
        generator.initialize(new NamedParameterSpec(name));
    }

    void chosen(boolean strong) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(new NamedParameterSpec(strong ? "ML-DSA-87" : "ML-DSA-44"));
    }

    void propertyWithFallback() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        Properties properties = new Properties();
        properties.setProperty("kem", "ML-KEM-1024");
        generator.initialize(new NamedParameterSpec(properties.getProperty("kem", "ML-KEM-512")));
    }

    void propertyWithFallbackInVariable(Properties properties, SecureRandom random)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM"); // Noncompliant {{(Key) ML-KEM}}
        String name = properties.getProperty("kem", "ML-KEM-512");
        NamedParameterSpec spec = new NamedParameterSpec(name);
        generator.initialize(spec, random);
    }

    void alias() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec first = new NamedParameterSpec("ML-DSA-87");
        NamedParameterSpec second = first;
        first = new NamedParameterSpec("ML-DSA-44");
        generator.initialize(second);
    }

    void constantField() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(CONSTANT);
    }

    void qualifiedConstantField() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(JcaNamedParameterSpecValueTestFile.CONSTANT);
    }

    void constantName() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(new NamedParameterSpec(NAME));
    }

    void mutableField() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(field);
    }

    void reassignedInLoop(int rounds) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-44");
        for (int i = 0; i < rounds; i++) {
            generator.initialize(spec);
            spec = new NamedParameterSpec("ML-DSA-87");
        }
    }

    void reassignedInTry(Properties properties) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-44");
        try {
            properties.load((java.io.InputStream) null);
            spec = new NamedParameterSpec("ML-DSA-87");
        } catch (java.io.IOException e) {
            properties.clear();
        }
        generator.initialize(spec);
    }

    void assignedOnce(boolean strong) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        final NamedParameterSpec spec;
        spec = (NamedParameterSpec) (new NamedParameterSpec("ML-DSA-" + "87"));
        generator.initialize(spec);
    }

    void mutableName() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(new NamedParameterSpec(mutableName));
    }

    void produced() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(ML_DSA_87);
    }

    void parameter(NamedParameterSpec spec) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA"); // Noncompliant {{(Key) ML-DSA}}
        generator.initialize(spec);
    }

    void reassignedByCaller() throws GeneralSecurityException {
        NamedParameterSpec spec = new NamedParameterSpec("ML-DSA-44");
        spec = new NamedParameterSpec("ML-DSA-87");
        parameter(spec);
    }
}
