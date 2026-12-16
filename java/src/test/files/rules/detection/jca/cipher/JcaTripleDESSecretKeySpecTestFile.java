import java.io.DataInputStream;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.SecretKeySpec;

class JcaTripleDESSecretKeySpecTestFile {
    Cipher threeKey(DataInputStream input) throws Exception {
        byte[] encoded = new byte[24];
        input.readFully(encoded);
        SecretKeySpec key = new SecretKeySpec(encoded, "DESede"); // Noncompliant {{(SecretKey) 3DES}}
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding", "BC"); // Noncompliant {{(SecretKey) 3DES}}
        cipher.init(Cipher.ENCRYPT_MODE, key);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("DESede"); // Noncompliant {{(SecretKey) 3DES}}
        factory.translateKey(key);
        return cipher;
    }

    Cipher twoKey(DataInputStream input) throws Exception {
        byte[] encoded = new byte[16];
        input.readFully(encoded);
        SecretKeySpec key = new SecretKeySpec(encoded, "DESede"); // Noncompliant {{(SecretKey) 3DES}}
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding", "BC"); // Noncompliant {{(SecretKey) 3DES}}
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher;
    }

    void otherLengths() throws Exception {
        KeyGenerator three = KeyGenerator.getInstance("DESede"); // Noncompliant {{(SecretKey) 3DES}}
        three.init(168);
        KeyGenerator two = KeyGenerator.getInstance("DESede"); // Noncompliant {{(SecretKey) 3DES}}
        two.init(112);
        new SecretKeySpec(new byte[24], "AES"); // Noncompliant {{(SecretKey) AES}}
        Cipher.getInstance("DESede/CBC/PKCS5Padding"); // Noncompliant {{(BlockCipher) 3DES-CBC}}
    }
}
