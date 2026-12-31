import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

class BlankAlgorithmTestFile {
    void call() throws Exception {
        setup("");
        Cipher.getInstance("  ");
        KeyGenerator.getInstance("AES"); // Noncompliant {{(SecretKey) AES}}
    }

    void setup(String name) throws Exception {
        Cipher.getInstance(name);
    }
}
