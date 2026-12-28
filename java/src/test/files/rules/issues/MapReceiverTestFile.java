import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.util.*;

class MapReceiverTestFile {
    public static void main(String[] args) throws Exception {
        Map<String, KeyPairGenerator> generators = new HashMap<>();
        generators.put("rsa", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        generators.get("rsa").initialize(3072);
        KeyPair pair = generators.get("rsa").generateKeyPair();
        System.out.println(((RSAPublicKey) pair.getPublic()).getModulus().bitLength());
    }

    void curve() throws GeneralSecurityException {
        final String key = "ec";
        var generators = new LinkedHashMap<String, KeyPairGenerator>();
        generators.put(key, (KeyPairGenerator.getInstance("EC"))); // Noncompliant {{(Key) EC}}
        (generators.get("ec")).initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
    }
}
