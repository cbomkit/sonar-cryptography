import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.pqc.legacy.picnic.PicnicKeyPairGenerator;
import org.bouncycastle.pqc.legacy.picnic.PicnicSigner;
import org.bouncycastle.pqc.legacy.rainbow.RainbowKeyPairGenerator;
import org.bouncycastle.pqc.legacy.rainbow.RainbowSigner;

/** Picnic and Rainbow, which Bouncy Castle 1.84 moved under org.bouncycastle.pqc.legacy and 1.86 removed. */
public class BcLegacy185TestFile {

    void keyPairs() {
        PicnicKeyPairGenerator picnic = new PicnicKeyPairGenerator(); // Noncompliant {{(Signature) Picnic}}
        RainbowKeyPairGenerator rainbow = new RainbowKeyPairGenerator(); // Noncompliant {{(Signature) Rainbow}}
    }

    void signers(CipherParameters key) {
        PicnicSigner picnic = new PicnicSigner(); // Noncompliant {{(Signature) Picnic}}
        picnic.init(true, key);
        RainbowSigner rainbow = new RainbowSigner(); // Noncompliant {{(Signature) Rainbow}}
        rainbow.init(true, key);
    }
}
