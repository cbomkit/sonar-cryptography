import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.HashMap;
import java.util.Map;

class MapReceiverIsolationTestFile {
    void independentEntries(String unknown) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> first = new HashMap<>();
        Map<String, KeyPairGenerator> second = new java.util.concurrent.ConcurrentHashMap<>();
        first.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        first.put("b", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        second.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        first.get("a").initialize(2048);
        second.get("a").initialize(4096);
        first.get(unknown).initialize(1024);
        first.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        first.get("a").initialize(3072);
    }

    void possibleOverwrite(String unknown, KeyPairGenerator other) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        map.put(unknown, other);
        map.get("a").initialize(1024);
    }

    void conditionalWrite(boolean replace, KeyPairGenerator other) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        if (replace) {
            map.put("a", other);
        }
        map.get("a").initialize(1024);
    }

    void alias(KeyPairGenerator other) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        var alias = map;
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        alias.put("a", other);
        map.get("a").initialize(1024);
    }

    void reassigned(Map<String, KeyPairGenerator> other) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        map = other;
        map.get("a").initialize(1024);
    }

    void deferredWrite(KeyPairGenerator other) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        Runnable replace = () -> map.put("a", other);
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        replace.run();
        map.get("a").initialize(1024);
    }

    void removed() throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        map.remove("a");
        map.get("a").initialize(1024);
    }

    void cleared() throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        map.put("a", KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        map.clear();
        map.get("a").initialize(1024);
    }

    void unknownKey(String key) throws GeneralSecurityException {
        Map<String, KeyPairGenerator> map = new HashMap<>();
        map.put(key, KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        map.get("a").initialize(1024);
    }

    void distinctBoxedKeys(KeyPairGenerator other) throws GeneralSecurityException {
        Map<Number, KeyPairGenerator> map = new HashMap<>();
        final long slot = 1;
        map.put(slot, other);
        map.put(1, KeyPairGenerator.getInstance("RSA")); // Noncompliant {{(Key) RSA}}
        map.get(slot).initialize(1024);
        map.get(1).initialize(8192);
    }
}
