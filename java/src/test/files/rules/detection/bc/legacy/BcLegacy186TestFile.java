import java.security.SecureRandom;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.pqc.legacy.bike.BIKEKEMExtractor;
import org.bouncycastle.pqc.legacy.bike.BIKEKEMGenerator;
import org.bouncycastle.pqc.legacy.bike.BIKEKeyPairGenerator;
import org.bouncycastle.pqc.legacy.bike.BIKEPrivateKeyParameters;
import org.bouncycastle.pqc.legacy.crystals.dilithium.DilithiumKeyPairGenerator;
import org.bouncycastle.pqc.legacy.crystals.dilithium.DilithiumSigner;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusSigner;

/** The classes Bouncy Castle 1.84 and 1.86 moved under org.bouncycastle.pqc.legacy. */
public class BcLegacy186TestFile {

    void keyPairs() {
        BIKEKeyPairGenerator bike = new BIKEKeyPairGenerator(); // Noncompliant {{(KeyEncapsulationMechanism) BIKE}}
        DilithiumKeyPairGenerator dilithium = new DilithiumKeyPairGenerator(); // Noncompliant {{(Signature) Dilithium}}
        SPHINCSPlusKeyPairGenerator sphincsPlus = new SPHINCSPlusKeyPairGenerator(); // Noncompliant {{(Signature) SLH-DSA}}
    }

    void signers(CipherParameters key) {
        DilithiumSigner dilithium = new DilithiumSigner(); // Noncompliant {{(Signature) Dilithium}}
        dilithium.init(true, key);
        SPHINCSPlusSigner sphincsPlus = new SPHINCSPlusSigner(); // Noncompliant {{(Signature) SLH-DSA}}
        sphincsPlus.init(true, key);
    }

    void kems(SecureRandom random, BIKEPrivateKeyParameters key) {
        BIKEKEMGenerator generator = new BIKEKEMGenerator(random); // Noncompliant {{(KeyEncapsulationMechanism) BIKE}}
        BIKEKEMExtractor extractor = new BIKEKEMExtractor(key); // Noncompliant {{(KeyEncapsulationMechanism) BIKE}}
    }
}
