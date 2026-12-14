import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.BCrypt;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

public class BcPasswordHashTestFile {

    void scrypt(byte[] password) {
        byte[] salt = new byte[16];
        byte[] key = SCrypt.generate(password, salt, 16384, 8, 1, 32); // Noncompliant {{(PasswordBasedKeyDerivationFunction) scrypt}}
    }

    void bcrypt(byte[] password, char[] chars, byte[] salt, int cost) {
        byte[] hash = BCrypt.generate(password, salt, 12); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-12}}
        String encoded = OpenBSDBCrypt.generate("2b", chars, salt, 10); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt-10}}
        // the cost is not known statically, so none is reported
        String unknownCost = OpenBSDBCrypt.generate(chars, salt, cost); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt}}
        boolean matches = OpenBSDBCrypt.checkPassword(encoded, chars); // Noncompliant {{(PasswordBasedKeyDerivationFunction) bcrypt}}
    }

    void argon2(byte[] password, byte[] salt) {
        Argon2Parameters parameters =
                new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id) // Noncompliant {{(PasswordBasedKeyDerivationFunction) Argon2id}}
                        .withSalt(salt)
                        .withIterations(3)
                        .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);

        // the no-argument builder selects Argon2i
        Argon2Parameters defaults = new Argon2Parameters.Builder().build(); // Noncompliant {{(PasswordBasedKeyDerivationFunction) Argon2i}}
    }
}
