import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.spec.DSAPrivateKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;

public class JcaDSAPrivateKeySpecConstantTestFile {

    public void test() throws NoSuchAlgorithmException, InvalidKeySpecException {
        KeyFactory factory = KeyFactory.getInstance("DSA"); // Noncompliant {{(PrivateKey) DSA}}
        factory.generatePrivate(spec());
    }

    public KeySpec spec() {
        return new DSAPrivateKeySpec(BigInteger.ONE, BigInteger.TWO, BigInteger.ONE, BigInteger.TWO);
    }
}
