import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.DSAPrivateKeySpec;
import java.security.spec.KeySpec;

class AmbiguousKeySpecTestFile {
    static final String P_SMALL = "23";
    static final String P_LARGE = "47";

    static PrivateKey privateKey(boolean small) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec;
        if (small) {
            spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        } else {
            spec = new DSAPrivateKeySpec(BigInteger.TWO, new BigInteger(P_LARGE), new BigInteger("23"), BigInteger.TWO);
        }
        return factory.generatePrivate(spec);
    }

    static PrivateKey reversed(boolean small) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec;
        if (!small) {
            spec = new DSAPrivateKeySpec(BigInteger.TWO, new BigInteger(P_LARGE), new BigInteger("23"), BigInteger.TWO);
        } else {
            spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        }
        return factory.generatePrivate(spec);
    }

    static PrivateKey optionalReplacement(boolean replace, KeySpec other) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        if (replace) {
            spec = other;
        }
        return factory.generatePrivate(spec);
    }

    static PrivateKey loop(int count) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        while (count-- > 0) {
            spec = new DSAPrivateKeySpec(BigInteger.TWO, new BigInteger(P_LARGE), new BigInteger("23"), BigInteger.TWO);
        }
        return factory.generatePrivate(spec);
    }

    static PrivateKey helper(String algorithm, int size) throws Exception {
        KeyFactory factory = KeyFactory.getInstance(algorithm);
        KeySpec spec;
        if (size == 5) {
            spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        } else {
            spec = new DSAPrivateKeySpec(BigInteger.TWO, new BigInteger(P_LARGE), new BigInteger("23"), BigInteger.TWO);
        }
        return factory.generatePrivate(spec);
    }

    static PrivateKey caller() throws Exception {
        return helper("DSA", 5); // Noncompliant {{(PrivateKey) DSA}}
    }

    static void loopCarried(KeySpec spec, int count) throws Exception {
        do {
            KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
            factory.generatePrivate(spec);
            spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        } while (--count > 0);
    }

    static PrivateKey interrupted(String before, String after) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec = new DSAPrivateKeySpec(BigInteger.ONE, new BigInteger(P_SMALL), new BigInteger("11"), new BigInteger("4"));
        try {
            Integer.parseInt(before);
            spec = new DSAPrivateKeySpec(BigInteger.TWO, new BigInteger(P_LARGE), new BigInteger("23"), BigInteger.TWO);
            Integer.parseInt(after);
        } catch (NumberFormatException e) {
            return factory.generatePrivate(spec);
        }
        return null;
    }
}
