import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.DSAPrivateKeySpec;
import java.security.spec.KeySpec;

class ReachingKeySpecTestFile {
    static final BigInteger SMALL = new BigInteger("23");
    static final BigInteger LARGE = new BigInteger("47");

    static void reassigned() throws Exception {
        KeySpec spec = new DSAPrivateKeySpec(BigInteger.ONE, SMALL, new BigInteger("11"), new BigInteger("4"));
        KeyFactory first = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        first.generatePrivate(spec);
        KeySpec saved = spec;
        spec = new DSAPrivateKeySpec(BigInteger.TWO, LARGE, SMALL, BigInteger.TWO);
        KeyFactory second = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        second.generatePrivate(spec);
        KeyFactory third = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        third.generatePrivate(saved);
    }

    static PrivateKey onlyReachingBranch(boolean stop) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec;
        if (stop) {
            spec = new DSAPrivateKeySpec(BigInteger.TWO, LARGE, SMALL, BigInteger.TWO);
            return null;
        } else {
            spec = new DSAPrivateKeySpec(BigInteger.ONE, SMALL, new BigInteger("11"), new BigInteger("4"));
        }
        return factory.generatePrivate(spec);
    }

    static PrivateKey overwrittenAfterBranch(boolean replace, KeySpec other) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        KeySpec spec = new DSAPrivateKeySpec(BigInteger.ONE, SMALL, new BigInteger("11"), new BigInteger("4"));
        if (replace) {
            spec = other;
        }
        spec = new DSAPrivateKeySpec(BigInteger.TWO, LARGE, SMALL, BigInteger.TWO);
        return factory.generatePrivate(spec);
    }

    static PrivateKey insideBranch(boolean replace, KeySpec spec) throws Exception {
        if (replace) {
            spec = new DSAPrivateKeySpec(BigInteger.TWO, LARGE, SMALL, BigInteger.TWO);
            KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
            return factory.generatePrivate((KeySpec) (spec));
        }
        return null;
    }
}
